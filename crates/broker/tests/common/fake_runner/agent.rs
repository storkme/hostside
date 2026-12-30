//! The fake agent: the guest agent's protocol (docs/engine.md) over the
//! socketpair the fake runner hands it, through `hostside-proto`'s own codec, as
//! `hostside-agent` speaks it over its vsock. One connection per operation, a
//! `ready` first, the host's first frame saying what the connection is for.
//!
//! Commands are scripted programs (`Program`); a detached one is kept in its
//! guest's workspace with a log of records and an exit, as the agent keeps it
//! under `/work/.sb/cmd/<id>/`, and is followed (`attach`), waited on
//! (`wait`), killed (`cmd_kill`) and pruned like the agent's. Files are a map
//! of paths under `/work`. The refusal words are the agent's.

use super::{end_vm, now_ms, Cmd, Fake, FakeRef, FrameRec, Program};
use hostside_proto::frame::{self, Found};
use hostside_proto::proto::{self, code, ty, Attach, Attached, Error, Exec, FilesGet, FilesPut, Format, Ok, Pong, Ready};
use serde_json::json;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const MIB: i64 = 1 << 20;
const PUT_MAX: u64 = 1 << 30;
const GET_MAX: u64 = 64 << 20;
const DATA_MAX: usize = 64 << 10;
const DETACHED_MAX: usize = proto::DETACHED_MAX;

/// Where a command is kept: a detached one by id in its guest's workspace,
/// a plain one (the connection is its life) by handle.
#[derive(Debug, Clone)]
enum At {
    Plain(u64),
    Detached(String),
    /// The boot daemon's log, which `attach` alone reads (HS-58).
    Daemon,
}

/// Reads a command under the lock, if it is still there.
fn with_cmd<T>(f: &FakeRef, vm: &str, at: &At, t: impl FnOnce(&Cmd) -> T) -> Option<T> {
    let g = f.lock().unwrap_or_else(|e| e.into_inner());
    match at {
        At::Plain(h) => g.plain.get(h).map(t),
        At::Detached(id) => g.vms.get(vm)?.ws.cmds.get(id).map(t),
        At::Daemon => g.vms.get(vm)?.ws.daemon.as_ref().map(t),
    }
}

fn with_cmd_mut(f: &FakeRef, vm: &str, at: &At, t: impl FnOnce(&mut Cmd)) -> bool {
    let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
    match at {
        At::Plain(h) => g.plain.get_mut(h).map(t).is_some(),
        At::Detached(id) => match g.vms.get_mut(vm) {
            Some(vm) => vm.ws.cmds.get_mut(id).map(t).is_some(),
            None => false,
        },
        At::Daemon => g.vms.get_mut(vm).and_then(|v| v.ws.daemon.as_mut()).map(t).is_some(),
    }
}

fn send(f: &FakeRef, vm: &str, stream: &mut UnixStream, t: u8, payload: &[u8]) -> std::io::Result<()> {
    let (body, len) = match t {
        ty::STDOUT | ty::STDERR | ty::DATA => (serde_json::Value::Null, Some(payload.len())),
        _ => (serde_json::from_slice(payload).unwrap_or(serde_json::Value::Null), None),
    };
    f.lock().unwrap_or_else(|e| e.into_inner()).frames.push(FrameRec {
        vm: vm.to_string(),
        dir: "sent",
        ty: ty::name(t),
        body,
        len,
        at: Instant::now(),
    });
    frame::write(stream, t, payload)
}

fn send_json<T: serde::Serialize>(f: &FakeRef, vm: &str, stream: &mut UnixStream, t: u8, v: &T) -> std::io::Result<()> {
    send(f, vm, stream, t, &proto::body(v))
}

fn refuse(f: &FakeRef, vm: &str, stream: &mut UnixStream, c: &str, message: &str) {
    let m = proto::cut(message.to_string(), proto::MESSAGE_MAX);
    let _ = send_json(f, vm, stream, ty::ERROR, &Error { code: c.to_string(), message: m });
}

/// The frame delay knob: an answer to this frame type comes later.
fn delayed(f: &FakeRef, t: u8) {
    let ms = f
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .frame_delay
        .iter()
        .find(|(k, _)| k == ty::name(t))
        .map(|d| d.1);
    if let Some(ms) = ms {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// Reads one frame, recorded; `None` when the connection is gone or broken.
fn recv(f: &FakeRef, vm: &str, stream: &mut UnixStream) -> Option<(u8, Vec<u8>)> {
    match frame::read(stream) {
        Ok(Ok(Found::Frame(t, p))) => {
            let (body, len) = match t {
                ty::STDOUT | ty::STDERR | ty::DATA | ty::STDIN => (serde_json::Value::Null, Some(p.len())),
                _ => (serde_json::from_slice(&p).unwrap_or(serde_json::Value::Null), None),
            };
            f.lock().unwrap_or_else(|e| e.into_inner()).frames.push(FrameRec {
                vm: vm.to_string(),
                dir: "recv",
                ty: ty::name(t),
                body,
                len,
                at: Instant::now(),
            });
            Some((t, p))
        }
        _ => None,
    }
}

/// One connection: `ready`, then the host's first frame.
pub fn session(f: FakeRef, vm: String, mut stream: UnixStream) {
    let (work, boot_ms, v) = {
        let g = f.lock().unwrap_or_else(|e| e.into_inner());
        match g.vms.get(&vm) {
            Some(v) => (v.work.clone(), v.boot_ms.unwrap_or(0) as u64, g.ready_v.unwrap_or(proto::VERSION)),
            None => return,
        }
    };
    let ready = Ready { v, agent: "hostside-agent".into(), build: None, work, boot_ms };
    if f.lock().unwrap_or_else(|e| e.into_inner()).silent_ready {
        // Held, saying nothing, until the broker gives up on it.
        let mut b = [0u8; 1];
        let _ = std::io::Read::read(&mut stream, &mut b);
        return;
    }
    if send_json(&f, &vm, &mut stream, ty::READY, &ready).is_err() {
        return;
    }
    // An agent that says `ready` and then reads nothing: whatever is sent to it stays unread.
    while f.lock().unwrap_or_else(|e| e.into_inner()).deaf_after_ready {
        std::thread::sleep(Duration::from_millis(20));
    }
    let Some((t, payload)) = recv(&f, &vm, &mut stream) else { return };
    // An agent that does not know the type: the refusal of an image older than the host.
    let unknown = {
        let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
        g.unknown_frame.as_deref() == Some(ty::name(t)) && g.unknown_frame.take().is_some()
    };
    if unknown {
        return refuse(&f, &vm, &mut stream, code::UNKNOWN_FRAME, &format!("{} frame (type {t:#04x}) where a request was looked for", ty::name(t)));
    }
    match t {
        ty::EXEC => match proto::parse::<Exec>(&payload) {
            Some(req) => exec(&f, &vm, &mut stream, req),
            None => refuse(&f, &vm, &mut stream, code::BAD_REQUEST, "the exec request does not read"),
        },
        ty::PING => ping(&f, &vm, &mut stream),
        ty::FILES_PUT => match proto::parse::<FilesPut>(&payload) {
            Some(req) => files_put(&f, &vm, &mut stream, req),
            None => refuse(&f, &vm, &mut stream, code::BAD_REQUEST, "the files_put request does not read"),
        },
        ty::FILES_GET => match proto::parse::<FilesGet>(&payload) {
            Some(req) => files_get(&f, &vm, &mut stream, req),
            None => refuse(&f, &vm, &mut stream, code::BAD_REQUEST, "the files_get request does not read"),
        },
        ty::ATTACH => match proto::parse::<Attach>(&payload) {
            Some(req) => attach(&f, &vm, &mut stream, req),
            None => refuse(&f, &vm, &mut stream, code::BAD_REQUEST, "the attach request does not read"),
        },
        ty::CMDS => cmds(&f, &vm, &mut stream),
        ty::CMD_KILL => match proto::parse::<proto::CmdKill>(&payload) {
            Some(req) => cmd_kill(&f, &vm, &mut stream, req),
            None => refuse(&f, &vm, &mut stream, code::BAD_REQUEST, "the cmd_kill request does not read"),
        },
        ty::CMD_FORGET => match proto::parse::<proto::CmdForget>(&payload) {
            Some(req) => cmd_forget(&f, &vm, &mut stream, req),
            None => refuse(&f, &vm, &mut stream, code::BAD_REQUEST, "the cmd_forget request does not read"),
        },
        ty::WAIT => match proto::parse::<proto::Wait>(&payload) {
            Some(req) => wait(&f, &vm, &mut stream, req),
            None => refuse(&f, &vm, &mut stream, code::BAD_REQUEST, "the wait request does not read"),
        },
        ty::CONNECT => match proto::parse::<proto::Connect>(&payload) {
            Some(req) => connect(&f, &vm, &mut stream, req),
            None => refuse(&f, &vm, &mut stream, code::BAD_REQUEST, "the connect request does not read"),
        },
        ty::HALT => {
            let _ = send_json(&f, &vm, &mut stream, ty::HALTING, &serde_json::json!({}));
            let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
            let running = g.vms.get(&vm).is_some_and(|v| v.running());
            if running {
                let u = g.usage_values();
                end_vm(g.vms.get_mut(&vm).unwrap(), "halt", &u);
            }
        }
        _ => refuse(&f, &vm, &mut stream, code::UNKNOWN_FRAME, &format!("{} frame (type {t:#04x}) where a request was looked for", ty::name(t))),
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

// ------------------------------------------------------------------ commands

fn work_of(f: &FakeRef, vm: &str) -> String {
    f.lock().unwrap_or_else(|e| e.into_inner()).vms.get(vm).map(|v| v.work.clone()).unwrap_or_default()
}

/// `exec`: a plain command, the connection's; or a detached one, the
/// agent's, followed from its first byte. The checks are the agent's, in its
/// order (docs/engine.md, *exec* and *Detached commands*).
fn exec(f: &FakeRef, vm: &str, stream: &mut UnixStream, req: Exec) {
    if std::mem::take(&mut f.lock().unwrap_or_else(|e| e.into_inner()).hang_up_on_exec) {
        return;
    }
    let mut bad = |c: &str, m: &str| refuse(f, vm, stream, c, m);
    if req.argv.is_empty() || req.argv.iter().any(|a| a.contains('\0')) {
        return bad(code::BAD_REQUEST, "argv is empty or holds a NUL");
    }
    if !req.cwd.starts_with('/') {
        return bad(code::BAD_REQUEST, "cwd is not absolute");
    }
    if req.env.keys().any(|k| k.is_empty() || k.contains('=') || k.contains('\0')) {
        return bad(code::BAD_REQUEST, "an env key is empty or holds '=' or NUL");
    }
    if req.detach && req.id.is_none() {
        return bad(code::BAD_REQUEST, "a detached exec needs an id");
    }
    let detach = req.id.is_some();
    let work = work_of(f, vm);
    if detach && work != "rw" {
        return bad(code::WORK_UNAVAILABLE, "a detached command needs a writable workspace");
    }
    let at = match req.id.as_deref() {
        Some(id) => {
            if !proto::id_is_well_formed(id) {
                return bad(code::BAD_REQUEST, "the id is not one the agent takes");
            }
            if id == proto::DAEMON_ID {
                return bad(code::BAD_REQUEST, "the id is reserved for the daemon's log");
            }
            // Judged under the lock, refused after it: a refusal records its
            // frame, which takes the lock again.
            let refused = {
                let g = f.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ws) = g.vms.get(vm).map(|v| &v.ws) else { return };
                if ws.cmds.contains_key(id) {
                    Some((code::BAD_REQUEST, "the id is that of a command this guest already has".to_string()))
                } else if ws.cmds.values().filter(|c| c.running()).count() >= DETACHED_MAX {
                    Some((code::TOO_MANY, format!("{DETACHED_MAX} detached commands run already; the most is {DETACHED_MAX}")))
                } else {
                    None
                }
            };
            if let Some((c, m)) = refused {
                return bad(c, &m);
            }
            At::Detached(id.to_string())
        }
        None => At::Plain(0),
    };
    let (fail_spawn, pid) = {
        let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
        let fail = std::mem::take(&mut g.fail_spawn);
        let oom = detach && std::mem::take(&mut g.oom_next);
        let capped = detach && std::mem::take(&mut g.capped_next);
        let program = g.program(&req.argv);
        let pid = 1000 + g.next();
        let cmd = Cmd {
            argv: req.argv.clone(),
            env: req.env.clone(),
            cwd: req.cwd.clone(),
            uid: req.uid,
            program: program.clone(),
            log: vec![],
            bytes: 0,
            started_ms: now_ms(),
            pid: pid as u32,
            exit: None,
            killed: None,
            wake: Arc::new((Mutex::new(false), Condvar::new())),
            oom,
            capped,
        };
        match &at {
            At::Plain(_) => {
                g.plain.insert(pid, cmd);
            }
            At::Detached(id) => {
                let ws = &mut g.vms.get_mut(vm).unwrap().ws;
                ws.cmds.insert(id.clone(), cmd);
                ws.order.insert(0, id.clone());
                prune(&mut g, vm);
            }
            // An exec is never the daemon's: its id is refused above.
            At::Daemon => unreachable!("no exec has the daemon's place"),
        }
        (fail, pid)
    };
    let at = match at {
        At::Plain(_) => At::Plain(pid),
        at => at,
    };
    if fail_spawn {
        // A fault before the fork leaves nothing: the id stays free.
        {
            let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
            g.plain.remove(&pid);
            if let At::Detached(id) = &at {
                if let Some(ws) = g.vms.get_mut(vm).map(|v| &mut v.ws) {
                    ws.cmds.remove(id);
                    ws.order.retain(|i| i != id);
                }
            }
        }
        return refuse(f, vm, stream, code::SPAWN, "fork: again");
    }
    {
        let (f2, vm2, at2) = (f.clone(), vm.to_string(), at.clone());
        std::thread::spawn(move || run_program(f2, vm2, at2));
    }
    if f.lock().unwrap_or_else(|e| e.into_inner()).silent_started {
        // The command runs; the agent says nothing. Held until the broker hangs up.
        let mut b = [0u8; 64];
        while matches!(std::io::Read::read(stream, &mut b), Ok(n) if n > 0) {}
        return;
    }
    delayed(f, ty::EXEC); // the command runs; its `started` is late
    if send_json(f, vm, stream, ty::STARTED, &serde_json::json!({ "pid": pid as u32 })).is_err() {
        // Nobody is left to read it: a plain command ends with its connection.
        if at.plain().is_some() {
            kill(f, vm, &at, "SIGKILL");
        }
        return;
    }
    {
        let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
        if g.silent_ready_after_started {
            g.silent_ready = true;
        }
    }
    if let At::Plain(h) = &at {
        // The host's way: a `kill`, or its going, ends a plain command.
        let (f3, vm3, at3) = (f.clone(), vm.to_string(), at.clone());
        let mut reader = match stream.try_clone() {
            Ok(r) => r,
            Err(_) => return,
        };
        std::thread::spawn(move || loop {
            match recv(&f3, &vm3, &mut reader) {
                Some((ty::KILL, p)) => {
                    let s = proto::parse::<proto::Signal>(&p).map(|k| k.signal).unwrap_or_default();
                    if !f3.lock().unwrap_or_else(|e| e.into_inner()).kill_ignored {
                        kill(&f3, &vm3, &at3, &signal_name(&s));
                    }
                }
                Some(_) => {}
                None => {
                    kill(&f3, &vm3, &at3, "SIGKILL");
                    return;
                }
            }
        });
        let _ = h;
    }
    follow(f, vm, stream, &at, 0, true);
    if let At::Plain(h) = &at {
        kill(f, vm, &at, "SIGKILL");
        f.lock().unwrap_or_else(|e| e.into_inner()).plain.remove(h);
    }
}

impl At {
    fn plain(&self) -> Option<u64> {
        match self {
            At::Plain(h) => Some(*h),
            At::Detached(_) | At::Daemon => None,
        }
    }
}

fn signal_name(s: &str) -> String {
    match s {
        "" | "SIGKILL" | "KILL" | "9" => "SIGKILL".into(),
        "SIGTERM" | "TERM" | "15" => "SIGTERM".into(),
        "SIGHUP" | "HUP" | "1" => "SIGHUP".into(),
        "SIGINT" | "INT" | "2" => "SIGINT".into(),
        _ => "SIGKILL".into(),
    }
}

fn signal_num(name: &str) -> i64 {
    match name {
        "SIGHUP" => 1,
        "SIGINT" => 2,
        "SIGTERM" => 15,
        _ => 9,
    }
}

fn kill(f: &FakeRef, vm: &str, at: &At, signal: &str) {
    with_cmd_mut(f, vm, at, |c| {
        if c.running() && c.killed.is_none() {
            c.killed = Some(signal.to_string());
            c.wake.1.notify_all();
        }
    });
}

/// The program's thread: its output as records, its end as the exit body.
fn run_program(f: FakeRef, vm: String, at: At) {
    let program = match with_cmd(&f, &vm, &at, |c| c.program.clone()) {
        Some(p) => p,
        None => return,
    };
    let plain = at.plain().is_some();
    let push = |f: &FakeRef, stream: u8, bytes: &[u8]| {
        with_cmd_mut(f, &vm, &at, |c| {
            c.log.push((stream, bytes.to_vec()));
            c.bytes += bytes.len() as u64;
            c.wake.1.notify_all();
        });
    };
    let killed = |f: &FakeRef| with_cmd(f, &vm, &at, |c| c.killed.clone()).flatten();
    let dead = Instant::now() + Duration::from_secs(3600);
    let sleep = |ms: u64, f: &FakeRef| -> bool {
        // Asleep in slices, a kill seen within 5 ms.
        let until = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < until {
            if killed(f).is_some() || Instant::now() > dead {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    };
    let steps: Vec<(u8, Vec<u8>)> = match &program {
        Program::Instant { stderr, stdout, .. } => {
            stderr.iter().map(|b| (ty::STDERR, b.clone())).chain(stdout.iter().map(|b| (ty::STDOUT, b.clone()))).collect()
        }
        Program::Slow { lines, .. } => (0..*lines).map(|i| (ty::STDOUT, format!("{i}\n").into_bytes())).collect(),
        Program::Outlived { stdout, .. } if stdout.len() > DATA_MAX => {
            stdout.chunks(DATA_MAX).map(|b| (ty::STDOUT, b.to_vec())).collect()
        }
        Program::Sleep { stdout, .. } | Program::Held { stdout, .. } | Program::Outlived { stdout, .. } => {
            vec![(ty::STDOUT, stdout.clone())]
        }
        Program::Never | Program::SpawnFail => vec![],
        Program::Signalled { stderr, .. } => vec![(ty::STDERR, stderr.clone())],
    };
    let exit_code = match &program {
        Program::Instant { exit, .. }
        | Program::Slow { exit, .. }
        | Program::Sleep { exit, .. }
        | Program::Held { exit, .. }
        | Program::Outlived { exit, .. } => Some(*exit),
        Program::Never | Program::SpawnFail | Program::Signalled { .. } => None,
    };
    let set_exit = |f: &FakeRef, body: serde_json::Value| {
        with_cmd_mut(f, &vm, &at, |c| {
            c.exit = Some(body);
            c.wake.1.notify_all();
        });
    };
    if let Program::SpawnFail = program {
        let t = now_ms();
        let body = if plain {
            serde_json::json!({"error": "spawn", "message": "the command ended without a status"})
        } else {
            serde_json::json!({"exit_code": null, "error": "spawn", "message": "fork: again", "ended_ms": t})
        };
        set_exit(&f, body);
        return;
    }
    let mut alive = true;
    for (i, (stream, bytes)) in steps.into_iter().enumerate() {
        if let Program::Slow { every_ms, .. } = program {
            if i > 0 && !sleep(every_ms, &f) {
                alive = false;
                break;
            }
        }
        push(&f, stream, &bytes);
    }
    if alive {
        let ms = match program {
            Program::Sleep { ms, .. } => ms,
            Program::Never | Program::Outlived { .. } => 86_400_000,
            _ => 0,
        };
        if ms > 0 {
            sleep(ms, &f);
        }
        if let Program::Held { .. } = program {
            // Until the test lets it go, or kills it.
            while !f.lock().unwrap().release && killed(&f).is_none() && Instant::now() < dead {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
    let t = now_ms();
    let killed = match &program {
        Program::Signalled { signal, .. } => Some(signal.to_string()),
        _ => killed(&f),
    };
    let body = if let Some(sig) = killed.filter(|_| !matches!(program, Program::Instant { .. } | Program::Outlived { .. })) {
        if plain {
            serde_json::json!({ "signal": sig })
        } else {
            serde_json::json!({ "exit_code": 128 + signal_num(&sig), "signal": sig, "ended_ms": t })
        }
    } else if plain {
        serde_json::json!({ "code": exit_code.unwrap_or(0) })
    } else {
        let mut b = serde_json::json!({ "exit_code": exit_code.unwrap_or(0), "code": exit_code.unwrap_or(0), "ended_ms": t });
        if with_cmd(&f, &vm, &at, |c| c.oom).unwrap_or(false) {
            b["oom"] = serde_json::json!(true);
        }
        if with_cmd(&f, &vm, &at, |c| c.capped).unwrap_or(false) {
            b["capped"] = serde_json::json!(true);
        }
        b
    };
    set_exit(&f, body);
}

/// The records from `from` output bytes on, as the agent's follower sends
/// them: a record that starts before `from` gives its rest, in its own
/// stream, and records of one stream go together into a frame, up to 64 KiB.
fn records_from(log: &[(u8, Vec<u8>)], from: u64, coalesce: bool) -> Vec<(u8, Vec<u8>)> {
    let mut pos = 0u64;
    let mut out: Vec<(u8, Vec<u8>)> = vec![];
    for (stream, bytes) in log {
        let end = pos + bytes.len() as u64;
        if end > from {
            let skip = from.saturating_sub(pos) as usize;
            let rest = &bytes[skip..];
            match out.last_mut() {
                Some((s, b)) if coalesce && s == stream && b.len() + rest.len() <= DATA_MAX => b.extend_from_slice(rest),
                _ => out.push((*stream, rest.to_vec())),
            }
        }
        pos = end;
    }
    out
}

/// Follows a command's output from `from`, live, until its exit; the exit
/// is the last frame. A write that fails ends the following (and, for a
/// plain command, the command).
fn follow(f: &FakeRef, vm: &str, stream: &mut UnixStream, at: &At, from: u64, with_output: bool) {
    let mut sent = from;
    loop {
        let (frames, exit, wake, delay_ms, stall) = {
            let g = f.lock().unwrap_or_else(|e| e.into_inner());
            let coalesce = !with_output || g.follow_frame_delay_ms == 0;
            let (frames, exit, wake) = match at {
                At::Plain(h) => match g.plain.get(h) {
                    Some(c) => (records_from(&c.log, sent, coalesce), c.exit.clone(), Some(c.wake.clone())),
                    None => return,
                },
                At::Detached(id) => match g.vms.get(vm).and_then(|v| v.ws.cmds.get(id)) {
                    Some(c) => (records_from(&c.log, sent, coalesce), c.exit.clone(), Some(c.wake.clone())),
                    None => return,
                },
                At::Daemon => match g.vms.get(vm).and_then(|v| v.ws.daemon.as_ref()) {
                    Some(c) => (records_from(&c.log, sent, coalesce), c.exit.clone(), Some(c.wake.clone())),
                    None => return,
                },
            };
            (frames, exit, wake, g.follow_frame_delay_ms, g.stalled_follow_after_exit)
        };
        let snapshot_stall = f.lock().unwrap_or_else(|e| e.into_inner()).stalled_snapshot;
        if with_output {
            let cut = f.lock().unwrap_or_else(|e| e.into_inner()).cut_frame.clone();
            for (stream_ty, bytes) in &frames {
                if delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
                if cut.as_deref() == Some(ty::name(*stream_ty)) {
                    // A frame cut in two: the header promises a body the connection never
                    // carries, and the connection goes (the caller returns and drops it), as
                    // a guest going mid-write does.
                    let promised = bytes.len() + 1 + 5;
                    let _ = stream.write_all(&frame::head(promised));
                    let _ = stream.write_all(&[*stream_ty]);
                    return;
                }
                if send(f, vm, stream, *stream_ty, bytes).is_err() {
                    if at.plain().is_some() {
                        kill(f, vm, at, "SIGKILL");
                    }
                    return;
                }
                sent += bytes.len() as u64;
            }
        } else {
            sent += frames.iter().map(|(_, b)| b.len() as u64).sum::<u64>();
        }
        if exit.is_none() && with_output {
            // A running command whose guest announced bytes it will not send, then went quiet
            // or dribbles empty frames: what a snapshot read of it waits on.
            match snapshot_stall {
                Some("silent") => {
                    let mut b = [0u8; 64];
                    while matches!(std::io::Read::read(stream, &mut b), Ok(n) if n > 0) {}
                    return;
                }
                Some("empty") => {
                    loop {
                        std::thread::sleep(Duration::from_millis(80));
                        if send(f, vm, stream, ty::STDOUT, b"").is_err() {
                            return;
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(exit) = exit {
            if with_output {
                match stall {
                    Some("silent") => {
                        let mut b = [0u8; 64];
                        while matches!(std::io::Read::read(stream, &mut b), Ok(n) if n > 0) {}
                        return;
                    }
                    Some("empty") => {
                        let mut i = 0u32;
                        loop {
                            std::thread::sleep(Duration::from_millis(80));
                            let r = if i.is_multiple_of(2) {
                                send(f, vm, stream, ty::STDOUT, b"")
                            } else {
                                send(f, vm, stream, 0x7e, b"{}")
                            };
                            if r.is_err() {
                                return;
                            }
                            i += 1;
                        }
                    }
                    Some("flood") => {
                        loop {
                            std::thread::sleep(Duration::from_millis(40));
                            if send(f, vm, stream, ty::STDOUT, b"0123456789abcdef0123456789abcdef\n").is_err() {
                                return;
                            }
                        }
                    }
                    _ => {}
                }
                if f.lock().unwrap_or_else(|e| e.into_inner()).stream_bad_error {
                    // A guest's `error` frame the broker cannot read: whole, of the right
                    // type, but its payload is no `proto::Error` JSON.
                    let _ = send(f, vm, stream, ty::ERROR, b"not json");
                    return;
                }
            }
            let _ = send_json(f, vm, stream, ty::EXIT, &exit);
            return;
        }
        if frames.is_empty() {
            if let Some(wake) = wake {
                let (lock, cvar) = &*wake;
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                let _ = cvar.wait_timeout(guard, Duration::from_millis(5));
            } else {
                return;
            }
        }
    }
}

fn attach(f: &FakeRef, vm: &str, stream: &mut UnixStream, req: Attach) {
    delayed(f, ty::ATTACH);
    if let (Some(_), Some(_)) = (req.offset, req.tail) {
        return refuse(f, vm, stream, code::BAD_REQUEST, "offset and tail together: one of the two");
    }
    // The daemon's log is read under its reserved id, as a command's is.
    let at = if req.id == proto::DAEMON_ID { At::Daemon } else { At::Detached(req.id.clone()) };
    let Some((bytes, running)) = with_cmd(f, vm, &at, |c| (c.bytes, c.running())) else {
        return refuse(f, vm, stream, code::NO_SUCH_COMMAND, "no command of this guest has that id");
    };
    let pad = f.lock().unwrap_or_else(|e| e.into_inner()).attach_size_pad;
    let running = running && !f.lock().unwrap_or_else(|e| e.into_inner()).attached_running_lie;
    let from = match (req.offset, req.tail) {
        (Some(o), None) => o.min(bytes),
        (None, Some(t)) => bytes.saturating_sub(t),
        _ => 0,
    };
    if send_json(f, vm, stream, ty::ATTACHED, &Attached { offset: from, size: bytes + pad, running }).is_err() {
        return;
    }
    follow(f, vm, stream, &at, from, true);
}

/// Holds a connection, saying nothing, until the broker hangs up; counted in `waits_held`.
fn hold_wait(f: &FakeRef, stream: &mut UnixStream) {
    f.lock().unwrap_or_else(|e| e.into_inner()).waits_held += 1;
    let mut b = [0u8; 64];
    while matches!(std::io::Read::read(stream, &mut b), Ok(n) if n > 0) {}
    f.lock().unwrap_or_else(|e| e.into_inner()).waits_held -= 1;
}

fn wait(f: &FakeRef, vm: &str, stream: &mut UnixStream, req: proto::Wait) {
    let (silent, broken, chatty) = {
        let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
        let one_of_the_next = g.silent_waits > 0;
        g.silent_waits = g.silent_waits.saturating_sub(1);
        (g.silent_wait || one_of_the_next, g.break_wait, g.chatty_wait)
    };
    if broken {
        return;
    }
    if chatty {
        let _ = send(f, vm, stream, ty::STDOUT, b"not a wait's frame");
    }
    if silent || chatty {
        return hold_wait(f, stream);
    }
    let at = At::Detached(req.id.clone());
    let Some(running) = with_cmd(f, vm, &at, |c| c.running()) else {
        return refuse(f, vm, stream, code::NO_SUCH_COMMAND, "no command of this guest has that id");
    };
    if running {
        follow(f, vm, stream, &at, 0, false);
    } else if let Some(exit) = with_cmd(f, vm, &at, |c| c.exit.clone()) {
        let _ = send_json(f, vm, stream, ty::EXIT, &exit);
    }
}

fn cmds(f: &FakeRef, vm: &str, stream: &mut UnixStream) {
    let list = {
        let g = f.lock().unwrap_or_else(|e| e.into_inner());
        let ws = &g.vms.get(vm).map(|v| &v.ws);
        let order = ws.map(|w| w.order.clone()).unwrap_or_default();
        let cmds: Vec<serde_json::Value> = order
            .iter()
            .filter_map(|id| ws.and_then(|w| w.cmds.get(id)).map(|c| c.entry(id)))
            .collect();
        json!({ "cmds": cmds })
    };
    let _ = send_json(f, vm, stream, ty::CMD_LIST, &list);
}

fn cmd_kill(f: &FakeRef, vm: &str, stream: &mut UnixStream, req: proto::CmdKill) {
    let at = At::Detached(req.id.clone());
    if f.lock().unwrap_or_else(|e| e.into_inner()).silent_kill {
        let mut b = [0u8; 64];
        while matches!(std::io::Read::read(stream, &mut b), Ok(n) if n > 0) {}
        return;
    }
    let Some(running) = with_cmd(f, vm, &at, |c| c.running()) else {
        return refuse(f, vm, stream, code::NO_SUCH_COMMAND, "no command of this guest has that id");
    };
    if running && !f.lock().unwrap_or_else(|e| e.into_inner()).kill_ignored {
        kill(f, vm, &at, &signal_name(&req.signal));
    }
    if f.lock().unwrap_or_else(|e| e.into_inner()).mute_kill {
        let mut b = [0u8; 64];
        while matches!(std::io::Read::read(stream, &mut b), Ok(n) if n > 0) {}
        return;
    }
    {
        // Before the answer: a test looks at it as soon as the kill has returned.
        let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
        if g.silent_ready_after_kill {
            g.silent_ready = true;
        }
    }
    let _ = send_json(f, vm, stream, ty::OK, &Ok { running: Some(running), ..Default::default() });
}

fn cmd_forget(f: &FakeRef, vm: &str, stream: &mut UnixStream, req: proto::CmdForget) {
    let forgotten: Result<(), (&str, &str)> = {
        let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
        match g.vms.get_mut(vm).map(|v| &mut v.ws) {
            None => Err((code::NO_SUCH_COMMAND, "no command of this guest has that id")),
            Some(ws) => match ws.cmds.get(&req.id) {
                None => Err((code::NO_SUCH_COMMAND, "no command of this guest has that id")),
                Some(c) if c.running() => Err((code::BAD_REQUEST, "the command still runs")),
                Some(_) => {
                    ws.cmds.remove(&req.id);
                    ws.order.retain(|i| *i != req.id);
                    Ok(())
                }
            },
        }
    };
    if let Err((c, m)) = forgotten {
        return refuse(f, vm, stream, c, m);
    }
    let _ = send_json(f, vm, stream, ty::OK, &Ok::default());
}

/// The agent prunes the oldest finished commands past `keep_cmds`.
fn prune(g: &mut Fake, vm: &str) {
    let keep = g.keep_cmds;
    let Some(ws) = g.vms.get_mut(vm).map(|v| &mut v.ws) else { return };
    let finished: Vec<String> = ws
        .order
        .iter()
        .filter(|id| ws.cmds.get(*id).is_some_and(|c: &Cmd| !c.running()))
        .cloned()
        .collect();
    for id in finished.iter().skip(keep) {
        ws.cmds.remove(id);
        ws.order.retain(|i| *i != *id);
    }
}

// ------------------------------------------------------------------ files

fn ping(f: &FakeRef, vm: &str, stream: &mut UnixStream) {
    let ms = f.lock().unwrap_or_else(|e| e.into_inner()).pong_ms;
    if ms > 0 {
        std::thread::sleep(Duration::from_millis(ms));
    }
    let g = f.lock().unwrap_or_else(|e| e.into_inner());
    let Some(v) = g.vms.get(vm) else { return };
    let (size, free, mem) = match v.work.as_str() {
        "none" => (None, None, None),
        _ => (
            Some((v.fs_mib * MIB) as u64),
            Some((v.fs_mib * MIB - v.disk_used_bytes()).max(0) as u64),
            Some(v.mem_mib * MIB),
        ),
    };
    let pong = Pong {
        v: proto::VERSION,
        uptime_ms: 1,
        work: v.work.clone(),
        work_size_bytes: size,
        work_free_bytes: free,
        orphans: 0,
        mem_total_bytes: mem.map(|m| m as u64),
        mem_available_bytes: mem.is_some().then_some(g.mem_available_bytes as u64),
        mem_peak_bytes: g.mem_peak_bytes,
        daemon_alive: None,
    };
    drop(g);
    let _ = send_json(f, vm, stream, ty::PONG, &pong);
}

fn join(path: &str, name: &str) -> String {
    format!("{}/{}", path.trim_end_matches('/'), name)
}

fn files_put(f: &FakeRef, vm: &str, stream: &mut UnixStream, req: FilesPut) {
    if f.lock().unwrap_or_else(|e| e.into_inner()).silent_put {
        // Everything is read and nothing is said, until the broker hangs up or the test
        // lets the upload go (`release_puts`: then an `ok`).
        let mut b = [0u8; 4096];
        let _ = stream.set_read_timeout(Some(Duration::from_millis(20)));
        loop {
            match std::io::Read::read(stream, &mut b) {
                Ok(0) => return,
                Ok(_) => {}
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => {
                    let g = f.lock().unwrap_or_else(|e| e.into_inner());
                    // A guest that ended takes its connections with it.
                    if !g.vms.get(vm).is_some_and(|v| v.running()) {
                        return;
                    }
                    if g.release_puts {
                        break;
                    }
                }
                Err(_) => return,
            }
        }
        let _ = stream.set_read_timeout(None);
        let _ = send_json(f, vm, stream, ty::OK, &Ok::default());
        return;
    }
    if f.lock().unwrap_or_else(|e| e.into_inner()).put_io_error {
        return refuse(f, vm, stream, code::IO_ERROR, "staging directory: PermissionDenied");
    }
    if work_of(f, vm) != "rw" {
        return refuse(f, vm, stream, code::WORK_UNAVAILABLE, "the workspace is not writable");
    }
    let rest = if req.path == proto::WORK {
        Ok("")
    } else {
        req.path.strip_prefix("/work/").ok_or(()).map(|r| r.trim_end_matches('/'))
    };
    let Ok(rest) = rest else {
        return refuse(f, vm, stream, code::NOT_UNDER_WORK, "the path is not under /work");
    };
    if req.path.len() > 4096 || req.path.contains('\0') || (!rest.is_empty() && rest.split('/').any(|c| c == ".." || c.is_empty())) {
        return refuse(f, vm, stream, code::NOT_UNDER_WORK, "the path does not stay under /work");
    }
    if req.size.is_some_and(|s| s > PUT_MAX) {
        return refuse(f, vm, stream, code::TOO_LARGE, "the tar is over the cap");
    }
    // The tar, in memory.
    let mut tar_bytes: Vec<u8> = vec![];
    loop {
        let Some((t, payload)) = recv(f, vm, stream) else { return };
        match t {
            ty::DATA => {
                tar_bytes.extend_from_slice(&payload);
                if tar_bytes.len() as u64 > PUT_MAX {
                    return refuse(f, vm, stream, code::TOO_LARGE, "the tar is over the cap");
                }
            }
            ty::END => break,
            _ => return refuse(f, vm, stream, code::UNKNOWN_FRAME, "a frame where data was looked for"),
        }
    }
    let total = tar_bytes.len() as u64;
    let read: Box<dyn Read + Send> = match req.format {
        Format::Tar => Box::new(std::io::Cursor::new(tar_bytes)),
        Format::TarGz => Box::new(flate2::read::MultiGzDecoder::new(std::io::Cursor::new(tar_bytes))),
    };
    let mut archive = tar::Archive::new(read);
    let entries = match archive.entries() {
        Ok(e) => e,
        Err(_) => return refuse(f, vm, stream, code::BAD_REQUEST, "not a tar"),
    };
    let mut files: Vec<(String, Vec<u8>)> = vec![];
    let mut dirs: Vec<String> = vec![];
    let mut links: Vec<(String, String)> = vec![];
    for entry in entries.flatten() {
        let mut entry = entry;
        // A pax global header (`git archive` writes one first) is metadata, passed over as the
        // real agent does (HS-55, crates/agent/src/tarput.rs).
        if entry.header().entry_type().is_pax_global_extensions() {
            continue;
        }
        let path = match entry.path() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(_) => return refuse(f, vm, stream, code::ESCAPE, "an entry has no path"),
        };
        let escapes = path.starts_with('/') || path.split('/').any(|c| c == "..");
        if escapes {
            return refuse(f, vm, stream, code::ESCAPE, "an entry would leave the destination");
        }
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            dirs.push(path);
            continue;
        }
        if kind.is_symlink() {
            let target = entry
                .link_name()
                .ok()
                .flatten()
                .map(|l| l.to_string_lossy().into_owned())
                .unwrap_or_default();
            if target.starts_with('/') {
                return refuse(f, vm, stream, code::ESCAPE, "an entry's target is absolute");
            }
            links.push((path, target));
            continue;
        }
        if !kind.is_file() {
            return refuse(f, vm, stream, code::UNSUPPORTED_ENTRY, "an entry is of a kind not taken");
        }
        let mut data = vec![];
        if entry.read_to_end(&mut data).is_err() {
            return refuse(f, vm, stream, code::IO_ERROR, "an entry cannot be read");
        }
        files.push((path, data));
    }
    let n = files.len() + dirs.len() + links.len();
    {
        let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
        if std::mem::take(&mut g.disk_full) {
            drop(g);
            return refuse(f, vm, stream, code::DISK_FULL, "the workspace has no room for the tar");
        }
        let Some(v) = g.vms.get_mut(vm) else { return };
        let base = if rest.is_empty() { "/work".to_string() } else { join("/work", rest) };
        for d in dirs {
            v.ws.dirs.insert(join(&base, &d));
        }
        for (p, _t) in links {
            v.ws.symlinks.insert(join(&base, &p));
        }
        for (p, data) in files {
            v.ws.files.insert(join(&base, &p), data);
        }
    }
    let _ = send_json(f, vm, stream, ty::OK, &Ok { files: Some(n as u64), bytes: Some(total), running: None });
}

fn files_get(f: &FakeRef, vm: &str, stream: &mut UnixStream, req: FilesGet) {
    delayed(f, ty::FILES_GET);
    if work_of(f, vm) == "none" {
        return refuse(f, vm, stream, code::WORK_UNAVAILABLE, "no workspace is mounted");
    }
    let Some(relative) = req.path.strip_prefix("/work/") else {
        return refuse(f, vm, stream, code::NOT_UNDER_WORK, "the path is not a file under /work");
    };
    if req.path.len() > 4096 || relative.is_empty() || relative.contains('\0') || relative.split('/').any(|c| c.is_empty() || c == ".." || c == ".") {
        return refuse(f, vm, stream, code::NOT_UNDER_WORK, "the path does not stay under /work");
    }
    // Judged under the lock, answered after it: a refusal records its frame,
    // which takes the lock again.
    let found: Result<Vec<u8>, (&str, &str)> = {
        let g = f.lock().unwrap_or_else(|e| e.into_inner());
        let Some(v) = g.vms.get(vm) else { return };
        (|| {
            // Component by component, as `openat2` with `RESOLVE_NO_SYMLINKS` would.
            let mut prefix = String::from("/work");
            let parts: Vec<&str> = relative.split('/').collect();
            for part in &parts[..parts.len() - 1] {
                prefix = join(&prefix, part);
                if v.ws.symlinks.contains(&prefix) {
                    return Err((code::SYMLINK, "a symlink is on the way"));
                }
                if v.ws.files.contains_key(&prefix) {
                    return Err((code::NO_SUCH_FILE, "a component of the path is not a directory"));
                }
            }
            let path = join("/work", relative);
            if v.ws.symlinks.contains(&path) {
                return Err((code::SYMLINK, "it is a symlink"));
            }
            let is_dir = v.ws.dirs.contains(&path)
                || v.ws.files.keys().any(|k| k.starts_with(&format!("{path}/")))
                || v.ws.symlinks.iter().any(|k| k.starts_with(&format!("{path}/")));
            if is_dir {
                return Err((code::NOT_A_FILE, "not a regular file"));
            }
            v.ws.files.get(&path).cloned().ok_or((code::NO_SUCH_FILE, "nothing at the path"))
        })()
    };
    let data = match found {
        Ok(d) => d,
        Err((c, m)) => return refuse(f, vm, stream, c, m),
    };
    if data.len() as u64 > GET_MAX {
        return refuse(f, vm, stream, code::TOO_LARGE, "the file is over the cap");
    }
    let fault = f.lock().unwrap_or_else(|e| e.into_inner()).get_fault.take();
    let mut size = data.len() as u64;
    let mut data = data;
    match fault {
        Some("short") | Some("empty") => size += 1,
        Some("long") => data.push(b'!'),
        _ => {}
    }
    if send_json(f, vm, stream, ty::FILE, &proto::File { size }).is_err() {
        return;
    }
    if fault == Some("stall") {
        let mut b = [0u8; 64];
        while matches!(std::io::Read::read(stream, &mut b), Ok(n) if n > 0) {}
        return;
    }
    if fault == Some("slow") {
        for chunk in data.chunks(1) {
            std::thread::sleep(Duration::from_millis(600));
            if send(f, vm, stream, ty::DATA, chunk).is_err() {
                return;
            }
        }
        let _ = send(f, vm, stream, ty::END, b"{}");
        return;
    }
    for chunk in data.chunks(DATA_MAX) {
        if send(f, vm, stream, ty::DATA, chunk).is_err() {
            return;
        }
    }
    match fault {
        Some("no_end") => {
            // The connection goes without the `end` frame: a guest that died mid-transfer.
            return;
        }
        Some("stall_mid") => {
            let mut b = [0u8; 64];
            while matches!(std::io::Read::read(stream, &mut b), Ok(n) if n > 0) {}
            return;
        }
        Some("empty") => {
            loop {
                std::thread::sleep(Duration::from_millis(80));
                if send(f, vm, stream, ty::DATA, b"").is_err() {
                    return;
                }
            }
        }
        _ => {}
    }
    let _ = send(f, vm, stream, ty::END, b"{}");
}

// ------------------------------------------------------------------ connect

fn connect(f: &FakeRef, vm: &str, stream: &mut UnixStream, req: proto::Connect) {
    use std::io::Write;
    use std::net::{Shutdown, SocketAddr, TcpStream};

    if std::mem::take(&mut f.lock().unwrap_or_else(|e| e.into_inner()).refuse_next_connect) {
        return refuse(f, vm, stream, code::REFUSED, "connect target refused by guest");
    }
    let test = f.lock().unwrap_or_else(|e| e.into_inner()).tunnel_to.clone();
    if let Some(test) = test {
        let (held, until) = std::sync::mpsc::channel();
        if test.send((stream.try_clone().unwrap(), held)).is_ok() {
            let _ = until.recv();
        }
        return;
    }
    if f.lock().unwrap_or_else(|e| e.into_inner()).deaf_tunnel {
        // The tunnel is taken and nothing of it is ever read.
        let _ = send_json(f, vm, stream, ty::OK, &Ok::default());
        while f.lock().unwrap_or_else(|e| e.into_inner()).deaf_tunnel {
            std::thread::sleep(Duration::from_millis(20));
        }
        // A reader that only paused: what waited for it is taken now.
        while let Ok(Ok(Found::Frame(t, p))) = frame::read(stream) {
            if t != ty::TUNNEL_DATA {
                break;
            }
            f.lock().unwrap_or_else(|e| e.into_inner()).tunnel_taken += p.len();
        }
        return;
    }
    enum Peer {
        Unix(UnixStream),
        Tcp(TcpStream),
    }
    let peer = match (req.unix.as_deref(), req.tcp_port) {
        (Some(path), None) => {
            if path.is_empty() || path.len() > 107 || !path.bytes().all(|b| (0x20..0x7f).contains(&b)) {
                return refuse(f, vm, stream, code::BAD_REQUEST, "invalid unix socket path");
            }
            if !path.starts_with('/') || path.ends_with('/') {
                return refuse(f, vm, stream, code::BAD_REQUEST, "invalid unix socket path");
            }
            for seg in path[1..].split('/') {
                if seg.is_empty() || seg == "." {
                    return refuse(f, vm, stream, code::BAD_REQUEST, "invalid unix socket path");
                }
                if seg == ".." {
                    return refuse(f, vm, stream, code::REFUSED, "unix path traversal refused");
                }
            }
            if !(path.starts_with("/run/") || path.starts_with("/work/"))
                || path == "/run/hostside" || path.starts_with("/run/hostside/")
                || path == "/work/.sb"
                || path.starts_with("/work/.sb/")
            {
                return refuse(f, vm, stream, code::REFUSED, "reserved unix socket path");
            }
            let host_path = {
                let g = f.lock().unwrap_or_else(|e| e.into_inner());
                g.unix_targets.get(path).cloned()
            };
            let Some(host_path) = host_path else {
                return refuse(f, vm, stream, code::NO_SUCH_FILE, "no such unix socket");
            };
            match UnixStream::connect(&host_path) {
                Ok(s) => Peer::Unix(s),
                Err(e) => return refuse(f, vm, stream, code::IO_ERROR, &format!("connect: {}", e.kind())),
            }
        }
        (None, Some(port)) => {
            if matches!(port, 0 | 1080 | 2500) {
                return refuse(f, vm, stream, code::REFUSED, "reserved tcp port");
            }
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    Peer::Tcp(s)
                }
                Err(e) => return refuse(f, vm, stream, code::IO_ERROR, &format!("connect: {}", e.kind())),
            }
        }
        _ => return refuse(f, vm, stream, code::BAD_REQUEST, "connect requires exactly one of unix or tcp_port"),
    };

    if let Ok(cloned) = stream.try_clone() {
        let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = g.vms.get_mut(vm) {
            if !v.running() {
                return;
            }
            v.tunnels.push(cloned);
        }
    }

    if send_json(f, vm, stream, ty::OK, &Ok::default()).is_err() {
        return;
    }

    fn relay_peer<P: Read + Write + Send + 'static>(
        mut peer_w: P,
        mut peer_r: P,
        shutdown_w: impl Fn(&P),
        shutdown_both: impl Fn(&P) + Send + Sync + 'static,
        stream: &mut UnixStream,
    ) {
        let Ok(mut stream_w) = stream.try_clone() else { return };
        let stream_w_lock = Arc::new(Mutex::new(()));
        let lock_up = Arc::clone(&stream_w_lock);
        let up = std::thread::spawn(move || {
            let mut buf = vec![0u8; DATA_MAX];
            loop {
                match peer_r.read(&mut buf) {
                    Ok(0) => {
                        let _g = lock_up.lock().unwrap();
                        let _ = frame::write(&mut stream_w, ty::TUNNEL_FIN, &[]);
                        return;
                    }
                    Ok(n) => {
                        let _g = lock_up.lock().unwrap();
                        if frame::write(&mut stream_w, ty::TUNNEL_DATA, &buf[..n]).is_err() {
                            return;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        let _g = lock_up.lock().unwrap();
                        let _ = frame::write(&mut stream_w, ty::TUNNEL_RST, &[]);
                        return;
                    }
                }
            }
        });
        let mut fin_seen = false;
        loop {
            match frame::read(stream) {
                Ok(Ok(Found::Frame(ty::TUNNEL_DATA, p))) => {
                    if fin_seen || peer_w.write_all(&p).is_err() {
                        shutdown_both(&peer_w);
                        break;
                    }
                }
                Ok(Ok(Found::Frame(ty::TUNNEL_FIN, _))) => {
                    if fin_seen {
                        shutdown_both(&peer_w);
                        break;
                    }
                    fin_seen = true;
                    shutdown_w(&peer_w);
                }
                _ => {
                    shutdown_both(&peer_w);
                    break;
                }
            }
        }
        let _ = up.join();
    }

    match peer {
        Peer::Unix(s) => {
            let Ok(r) = s.try_clone() else { return };
            relay_peer(
                s,
                r,
                |p| { let _ = p.shutdown(Shutdown::Write); },
                |p| { let _ = p.shutdown(Shutdown::Both); },
                stream,
            );
        }
        Peer::Tcp(s) => {
            let Ok(r) = s.try_clone() else { return };
            relay_peer(
                s,
                r,
                |p| { let _ = p.shutdown(Shutdown::Write); },
                |p| { let _ = p.shutdown(Shutdown::Both); },
                stream,
            );
        }
    }
}
