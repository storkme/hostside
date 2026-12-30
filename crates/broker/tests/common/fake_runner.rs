//! A fake runner (docs/runner.md): the runner's API, HTTP/1.1 over a Unix
//! socket, guests in memory, and behind `open` a **fake agent** speaking the
//! real protocol (docs/engine.md) through `hostside-proto`'s own codec, on a
//! socketpair as the real agent speaks on its vsock.
//!
//! Knobs: fail the next call (or the next of one key), delay an answer,
//! a guest that cannot boot, no room (slots, disks, the state filesystem), a
//! full disk, a missing file, a directory, a symlink, a read-only workspace,
//! a guest that crashes, a runner that restarts, a command that is OOM-killed
//! or cannot spawn, pruned logs, a character split across two frames, a
//! guest's console (sent in pieces, or broken off) and the consoles a delete
//! keeps. Every
//! request the runner receives and every frame the agent exchanges is kept.
//!
//! Nothing here is a test of the real runner or the real agent: it keeps the
//! broker honest until they are merged, then `contract/runner/` records their
//! exchanges and this fake is checked against them.

// The handlers answer a refusal as `Err(Response)` beside `Ok(Response)`:
// both are answers, on a test's path, and boxing one would only add noise.
#![allow(clippy::result_large_err)]

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

pub mod agent;

pub type FakeRef = Arc<Mutex<Fake>>;

/// A request the runner received.
#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: Vec<u8>,
    /// Its `Broker-Request-Id`, if it carried one.
    pub request_id: Option<String>,
    pub upgrade: Option<String>,
}

impl Recorded {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

/// A frame the agent exchanged with the broker over some guest's `open`:
/// `dir` is `recv` (the broker's, received) or `sent` (the agent's answer).
#[derive(Debug, Clone)]
pub struct FrameRec {
    pub vm: String,
    pub dir: &'static str,
    pub ty: &'static str,
    pub body: Value,
    /// A data frame's payload length (its bytes are never kept).
    pub len: Option<usize>,
    /// When the fake sent or read it.
    pub at: std::time::Instant,
}

/// What a command does. The fake's programs are scripted: output frames,
/// an exit code, and how long they take.
#[derive(Debug, Clone)]
pub enum Program {
    /// The frames, stderr then stdout, at once; then the exit.
    Instant { stderr: Vec<Vec<u8>>, stdout: Vec<Vec<u8>>, exit: i64 },
    /// `lines` lines on stdout (`"0\n"`, `"1\n"`, ...), `every_ms` apart, then exit.
    Slow { every_ms: u64, lines: u32, exit: i64 },
    /// Stdout, then nothing for `ms`, then the exit.
    Sleep { ms: u64, stdout: Vec<u8>, exit: i64 },
    /// Stdout, then nothing until the test lets it go (`Fake::release`), then the exit: a
    /// command a test must find running and then see end by itself, on any machine.
    Held { stdout: Vec<u8>, exit: i64 },
    /// Nothing until killed (then a signal's exit).
    Never,
    /// Stdout, then nothing until killed, then the exit `exit` and no signal: a command whose
    /// main process ended and whose output a child of it holds open, which the agent ends
    /// only when the output closes (the kill of its group).
    Outlived { stdout: Vec<u8>, exit: i64 },
    /// The end without a status (`error spawn`).
    SpawnFail,
    /// Stderr, then the end by a signal nobody here sent (the guest's OOM killer, say).
    Signalled { stderr: Vec<u8>, signal: &'static str },
}

impl Program {
    pub fn instant() -> Program {
        Program::Instant { stderr: vec![b"err\n".to_vec()], stdout: vec![b"out\n".to_vec()], exit: 3 }
    }
    /// What a `/v1` detached command did in the old fake: `detached\n`, exit 0.
    pub fn detached() -> Program {
        Program::Instant { stderr: vec![], stdout: vec![b"detached\n".to_vec()], exit: 0 }
    }
}

/// The command of a detached exec, as the agent keeps it: a log of records
/// (`u8 stream | u32_be length | bytes` on the real agent; `(stream, bytes)`
/// here), its end, and the flag a kill raises.
#[derive(Debug)]
pub struct Cmd {
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cwd: String,
    pub uid: u32,
    pub program: Program,
    pub log: Vec<(u8, Vec<u8>)>,
    pub bytes: u64,
    pub started_ms: i64,
    pub pid: u32,
    /// The `exit` frame's body, once ended.
    pub exit: Option<Value>,
    /// The signal a kill asked for, if any.
    pub killed: Option<String>,
    /// Woken at every record and at the end.
    pub wake: Arc<(Mutex<bool>, Condvar)>,
    /// The command was oom-killed (the knob `oom_next`).
    pub oom: bool,
    /// Its log reached the agent's cap (the knob `capped_next`).
    pub capped: bool,
}

impl Cmd {
    /// The boot daemon's log: `log` as records, and its end (`None`: it runs).
    pub fn daemon_log(log: Vec<(u8, Vec<u8>)>, exit: Option<Value>) -> Cmd {
        Cmd {
            argv: vec![],
            env: BTreeMap::new(),
            cwd: String::new(),
            uid: 1000,
            program: Program::detached(),
            bytes: log.iter().map(|(_, b)| b.len() as u64).sum(),
            log,
            started_ms: 0,
            pid: 0,
            exit,
            killed: None,
            wake: Arc::new((Mutex::new(false), Condvar::new())),
            oom: false,
            capped: false,
        }
    }

    pub(crate) fn running(&self) -> bool {
        self.exit.is_none()
    }

    fn entry(&self, id: &str) -> Value {
        json!({"id": id, "running": self.running(), "pid": self.running().then_some(self.pid),
               "started_ms": self.started_ms, "bytes": self.bytes, "exit": self.exit})
    }
}

/// The agent's side of a guest: its workspace, kept across boots.
#[derive(Debug, Default)]
pub struct Workspace {
    pub files: BTreeMap<String, Vec<u8>>,
    pub dirs: BTreeSet<String>,
    pub symlinks: BTreeSet<String>,
    /// Detached commands the agent still has, by id.
    pub cmds: BTreeMap<String, Cmd>,
    /// Newest first, the order of `cmd_list`.
    pub order: Vec<String>,
    /// The boot daemon's output as the agent keeps it (HS-58): a command's log under the
    /// reserved id `daemon`, outside the table (never listed, pruned or counted), read by
    /// `attach` alone. Set by a test; none of a boot's keeps it.
    pub daemon: Option<Cmd>,
}

/// A guest on the runner.
#[derive(Debug)]
pub struct Vm {
    pub state: String,
    pub vcpus: i64,
    pub mem_mib: i64,
    pub disk_mib: i64,
    /// The filesystem's size as the agent has it: the disk's, resized at
    /// every boot (the `resize2fs` of step 2's follow-ups).
    pub fs_mib: i64,
    /// As the runner's: when the session started, at the create or at the last start.
    pub session_start_ms: Option<i64>,
    pub started_ms: Option<i64>,
    pub deadline_ms: Option<i64>,
    /// The session was booted with `"deadline_ms": "none"`: said `"none"` until it stops.
    pub no_end: bool,
    pub boot_ms: Option<i64>,
    pub names: Vec<String>,
    pub any_name: bool,
    /// `{"reason","at_ms","usage"}` once a session has ended.
    pub last_end: Option<Value>,
    /// The running session's CPU so far, as the runner's sampler last read it: the guest
    /// object's `last_cpu_usec` while it runs. None (left out) until a test sets it, as a
    /// runner gives none before its first sample, and as one from before the field; a boot
    /// clears it.
    pub cpu_so_far: Option<i64>,
    /// The workspace as the agent reports it at boot (`rw`, `ro`, `none`).
    pub work: String,
    /// What the sparse file holds, before anything was written.
    pub disk_used_base: i64,
    pub ws: Workspace,
    /// Open `connect` streams, shut down when the VM stops.
    pub tunnels: Vec<std::os::unix::net::UnixStream>,
    pub daemon_entrypoint: Option<String>,
    pub bundle: Option<String>,
    pub cap_enabled: bool,
    pub principal: Option<Value>,
    pub grants: Option<Value>,
    pub own: Option<Value>,
    pub next_caps: Value,
    /// The proxy's counts of the running guest so far, as `GET …/network` answers them live
    /// (`{}` until a test says the guest used its network: HS-140's sweep keeps a sandbox whose
    /// counts rose from an idle stop, so every idle-stop test relies on this empty default).
    pub next_names: Value,
    /// Its session's end says its counts were lost (HS-59: a proxy that never gave them, a
    /// clear the gateway never acked), the names and caps it has kept as they are.
    pub next_counts_lost: bool,
    /// Its console's bytes as the runner keeps them, and whether its start was dropped.
    pub console: Vec<u8>,
    pub console_cut: bool,
    /// HS-88: sealed by an environment's `PUT` (`POST /v1/vms/{id}/seal`): never started or
    /// grown again; copied and deleted alone.
    pub sealed: bool,
    /// The image its last boot was from (the fake's `image` then); null before its first boot.
    pub image: Option<String>,
    /// HS-111: its last boot was asked `audit_connections` (and the fake's health says it
    /// keeps them): the guest object says so, and `GET …/connections` answers `connections`.
    pub audit_connections: bool,
    /// HS-111: what `GET /v1/vms/{id}/connections` answers for it (the runner's route's
    /// shape); a test sets the records.
    pub connections: Value,
}

/// A console a delete kept (`DELETE …?keep_until_ms=`): its bytes, its cut, until when.
#[derive(Debug, Clone)]
pub struct KeptConsole {
    pub bytes: Vec<u8>,
    pub cut: bool,
    pub until_ms: i64,
}

impl Vm {
    pub fn disk_used_bytes(&self) -> i64 {
        self.disk_used_base + self.ws.files.values().map(|v| v.len() as i64).sum::<i64>()
    }

    pub(crate) fn running(&self) -> bool {
        self.state == "running"
    }

    pub fn obj(&self, id: &str) -> Value {
        let mut o = json!({
            "id": id, "state": self.state, "vcpus": self.vcpus, "mem_mib": self.mem_mib,
            "disk_size_bytes": self.disk_mib << 20, "disk_used_bytes": self.disk_used_bytes(),
            "session_start_ms": self.session_start_ms,
            "started_ms": self.started_ms,
            "deadline_ms": if self.no_end && self.state != "stopped" { json!("none") } else { json!(self.deadline_ms) },
            "boot_ms": self.boot_ms,
            "work": self.work, "last_end": self.last_end, "image": self.image,
        });
        // As the runner: the session's CPU so far only while it runs, and only once read.
        if let Some(cpu) = self.cpu_so_far.filter(|_| self.running()) {
            o["last_cpu_usec"] = json!(cpu);
        }
        // As the runner's `meta.json`: `sealed` only when true.
        if self.sealed {
            o["sealed"] = json!(true);
        }
        // As the runner since HS-111: `audit_connections` only when the session keeps records.
        if self.audit_connections {
            o["audit_connections"] = json!(true);
        }
        o
    }

    /// A guest as a create makes one, before its boot.
    pub fn made(vcpus: i64, mem_mib: i64, disk_mib: i64, disk_used_base: i64, ws: Workspace) -> Vm {
        Vm {
            state: "starting".into(),
            vcpus,
            mem_mib,
            disk_mib,
            fs_mib: 0,
            session_start_ms: None,
            started_ms: None,
            deadline_ms: None,
            no_end: false,
            boot_ms: None,
            names: vec![],
            any_name: false,
            last_end: None,
            cpu_so_far: None,
            work: String::new(),
            disk_used_base,
            ws,
            tunnels: vec![],
            daemon_entrypoint: None,
            bundle: None,
            cap_enabled: false,
            principal: None,
            grants: None,
            own: None,
            next_caps: Value::Null,
            next_names: json!({}),
            next_counts_lost: false,
            console: vec![],
            console_cut: false,
            sealed: false,
            image: None,
            audit_connections: false,
            connections: json!({"session": 1, "connections": [], "total": null, "lost": false}),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub slots: usize,
    pub vcpus_max: i64,
    pub mem_mib_max: i64,
    pub disk_mib_max: i64,
    pub disks_max_bytes: i64,
    pub state_free_bytes: i64,
    pub state_reserve_bytes: i64,
    pub max_lifetime_secs: i64,
    /// As `max_lifetime_secs = "none"`: no maximum, and a session may have no deadline.
    pub no_end: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            slots: 8,
            vcpus_max: 2,
            mem_mib_max: 2048,
            disk_mib_max: 16384,
            disks_max_bytes: 100 << 30,
            state_free_bytes: 100 << 30,
            state_reserve_bytes: 10 << 30,
            max_lifetime_secs: 86_400,
            no_end: false,
        }
    }
}

/// What the fake does with a create's or a start's `own`, a client's own capabilities
/// (proposal 0013; docs/cap.md, *A trusted client's own capabilities*).
#[derive(Debug, Clone, PartialEq)]
pub enum Own {
    /// As the runner since the proposal: an object is taken with `cap_enabled` (either alone a
    /// `bad_request`, in the runner's words), and booted. The fake judges nothing of the
    /// definitions: the gateway's place is not its.
    Take,
    /// As a runner from before the field: a call that carries it is refused `bad_request` in
    /// serde's words, before anything else of the body is read. Such a runner is from before
    /// `own_grants` too (HS-206): a create, a start or a grants change that carries that field is
    /// refused the same way.
    Older,
    /// The gateway refused the part at the registration: `own_refused` (400) with this `where`
    /// and `word`, as the runner passes them on (crates/runner/src/error.rs).
    Refused { r#where: String, word: String },
}

pub struct Fake {
    pub vms: BTreeMap<String, Vm>,
    pub requests: Vec<Recorded>,
    pub frames: Vec<FrameRec>,
    pub limits: Limits,
    /// What the health says of `/dev/kvm`; None leaves the field out (a runner older than it).
    pub kvm: Option<bool>,
    /// HS-111: what the health says of `connection_audit`; None leaves the field out (a runner
    /// older than it, which must never be sent `audit_connections`).
    pub connection_audit: Option<bool>,
    /// What the health says of `share_base_image`; None leaves the field out, and a body that
    /// carries the field is then refused in serde's words, as a runner from before it refuses it.
    pub share_base_image: Option<bool>,
    /// What the health says of `guest_cache_keep`; None leaves the field out, and a body that
    /// carries `guest_cache_keep_mib` is then refused in serde's words, as a runner from before it.
    pub guest_cache_keep: Option<bool>,
    /// What a create's or a start's does with `own`, a client's own capabilities (proposal 0013).
    pub own: Own,
    /// The next runner request answers with this status and body.
    pub fail_next: Option<(u16, Value)>,
    /// The next runner request (but an `open`, which upgrades) answers with this status and
    /// these bytes as its body, whatever they read as: a body that is not JSON, as a taken
    /// runner's could be (the broker's own tests of a call that carried a part read it).
    pub fail_next_raw: Option<(u16, Vec<u8>)>,
    /// The next runner request whose `"<METHOD> <path> <body>"` contains the
    /// key answers with this status and body (the others are served).
    pub fail_on: Option<(String, u16, Value)>,
    /// Set: every request is recorded and refused `unavailable` (503), as a runner that is not
    /// there answers nothing the broker can read.
    pub away: bool,
    /// A request whose `"<METHOD> <path>?<query> <body>"` contains the key is
    /// applied at once but answered this many ms later.
    pub delay: Vec<(String, u64)>,
    /// (key, guest): the guest ends (a crash) as the next request whose
    /// `"<METHOD> <path> <body>"` contains the key arrives, before it is served.
    pub end_before: Option<(String, String)>,
    /// The next request whose `"<METHOD> <path> <body>"` contains the key is served, and its
    /// answer's body breaks off before a byte of it: the act done, the reply lost.
    pub lose_reply: Option<String>,
    /// A frame of the agent (by its type's name) is answered this many ms
    /// later: a `files_get` that never comes, a `wait` held open, an `exec`
    /// whose command runs but whose `started` is late.
    pub frame_delay: Vec<(String, u64)>,
    /// How long a boot takes (the runner waits for `ready`).
    pub boot_ms: u64,
    /// The next boot fails, `boot_failed`: a create's guest is removed, a start's stays stopped.
    pub boot_fail: bool,
    /// A new session reports this workspace state.
    pub work: String,
    /// What a session's end reports: the CPU it used, and the bytes.
    pub cpu_usec: i64,
    /// Set: the CPU was never read, so an end says null for it.
    pub cpu_unread: bool,
    pub duration_ms: i64,
    pub ingress_bytes: i64,
    pub egress_bytes: i64,
    /// The hostnames the session's proxy granted and refused over the whole session, as the
    /// runner's `last_end.usage.names` carries them (the audit's, at the end: a running guest's
    /// live answer is its `Vm::next_names`).
    pub names: Value,
    /// What each guest's disk holds before anything is written.
    pub disk_used_bytes: i64,
    /// The guest's available memory, in `pong`.
    pub mem_available_bytes: i64,
    /// The peak memory the agent says, in its `pong` and at the end; none unless a test sets it.
    pub mem_peak_bytes: Option<u64>,
    /// A session's wait for a core; None leaves the key out, as an older runner does.
    pub cpu_wait_usec: Option<i64>,
    /// The health's `host_cpu_wait_percent` as sent; None leaves it out, as an older runner does.
    pub host_cpu_wait_percent: Option<Value>,
    /// The agent delays every `pong` this long (past the broker's 2 s, the
    /// fields are absent).
    pub pong_ms: u64,
    /// The default program's exit code.
    pub cmd_exit: i64,
    /// The default program writes this many bytes of `x` to stdout first.
    pub stdout_bytes: usize,
    /// Set: the default program is slow (two lines this far apart).
    pub slow_ms: u64,
    /// `sleep N` runs `N` times this long, on the wall clock: for a command whose end a test
    /// waits for. One that must outlast the test's assertions is `sleep infinity`.
    pub sleep_unit_ms: u64,
    /// Set: every `Program::Held` command ends.
    pub release: bool,
    /// Programs by `argv[0]`, over the built-in ones; or by the start of the command line (its
    /// words joined by spaces, cut at a word's end: `git -C /work/sandbox fetch` is the fetch of
    /// a create from a commit id, not its other steps). Of the keys that match, the longest wins.
    pub programs: BTreeMap<String, Program>,
    /// The most commands' directories the agent keeps (64 on the real one).
    pub keep_cmds: usize,
    /// Set: the workspace has no room for the next upload.
    pub disk_full: bool,
    /// Set: the next command cannot spawn.
    pub fail_spawn: bool,
    /// Set: the agent hangs up on the next `exec` without answering it (a
    /// transport failure after the exec was sent).
    pub hang_up_on_exec: bool,
    /// Set: every agent connection's `ready` says this protocol version, as an
    /// image built from another commit's agent would.
    pub ready_v: Option<u8>,
    /// Set: the next frame of this type's name (`"wait"`, `"cmd_kill"`, ...) is
    /// answered `unknown_frame`, as an agent that does not know the type does.
    pub unknown_frame: Option<String>,
    /// Set: an agent that never says `ready` (it accepts the connection and holds it).
    pub silent_ready: bool,
    /// Set: an agent that starts the next exec and never says `started` (it holds the connection).
    pub silent_started: bool,
    /// A `cmd_kill` is held unanswered until the broker hangs up.
    pub silent_kill: bool,
    /// Set: an upload is read and never answered (the agent holds the connection).
    pub silent_put: bool,
    /// Set: the uploads `silent_put` holds are answered `ok` after all, and let go.
    pub release_puts: bool,
    /// Set: an upload is answered `io_error`, the guest's own fault, as the agent's
    /// staging or move can fail.
    pub put_io_error: bool,
    /// The type's name of the next frame of a command's follow (`STDOUT`, `STDERR`): it is
    /// written cut in two — a header promising a body the connection never carries — and
    /// the connection goes, as a guest going mid-write does.
    pub cut_frame: Option<String>,
    /// Set: a `wait` is held unanswered until the broker hangs up.
    pub silent_wait: bool,
    /// Set: a `wait`'s connection is closed at once, unanswered.
    pub break_wait: bool,
    /// The next so many `wait`s are held unanswered until the broker hangs up; those after
    /// them are served.
    pub silent_waits: usize,
    /// Set: a `cmd_kill` kills, and is never answered (the agent holds the connection).
    pub mute_kill: bool,
    /// Set: a `wait` is answered a `stdout` frame (which no wait carries), then held.
    pub chatty_wait: bool,
    /// How the next `files_get` misbehaves (SEC-BOUND-03): `no_end`, its data sent and the
    /// connection closed without the `end` frame; `short`, one byte less than it announced;
    /// `long`, one byte more; `stall`, announces `FILE` then goes silent; `stall_mid`, sends
    /// data then goes silent before `end`; `empty`, sends data then loops sending empty `DATA`
    /// frames; `slow`, sends 1-byte `DATA` chunks 600 ms apart then `end`. None: as the agent is.
    pub get_fault: Option<&'static str>,
    /// The `wait` connections held open now (`silent_wait`, `chatty_wait`).
    pub waits_held: usize,
    /// Set: a `cmd_kill` is answered `ok` and kills nothing.
    pub kill_ignored: bool,
    /// Set: after `exec` sends `started`, flip `silent_ready = true` so subsequent agent opens stall.
    pub silent_ready_after_started: bool,
    /// Set: just before `cmd_kill` answers `ok`, flip `silent_ready = true` so `kill_sent`'s `wait` open stalls.
    pub silent_ready_after_kill: bool,
    /// Set: in `follow(with_output = true)`, emit each log record separately with this delay (ms) between them.
    pub follow_frame_delay_ms: u64,
    /// Set: in `follow(with_output = true)` once `exit` is present, do not send `exit`:
    /// `"silent"` holds the stream quiet, `"empty"` sends empty stdout/unknown frames,
    /// `"flood"` sends non-empty stdout frames continuously.
    pub stalled_follow_after_exit: Option<&'static str>,
    /// Added to the `size` an `attached` answer announces, so a snapshot read of a running
    /// command waits for bytes that never come (a guest that lies about its log's size).
    pub attach_size_pad: u64,
    /// Set: the `running` an `attached` answer reports is `false`, even of a command that
    /// still runs (a guest's lie about its own state).
    pub attached_running_lie: bool,
    /// Set: in `follow(with_output = true)` while the command still runs (no `exit` yet), do
    /// not follow it: `"silent"` holds the stream quiet, `"empty"` sends empty stdout frames.
    pub stalled_snapshot: Option<&'static str>,
    /// Set: after its `ready` the agent reads nothing more, for as long as this stays set.
    pub deaf_after_ready: bool,
    /// Set: a `connect` is answered `ok` and nothing of the tunnel is read, for as long as
    /// this stays set. Once it is not, the tunnel's frames are read to its end, their data
    /// counted in `tunnel_taken`.
    pub deaf_tunnel: bool,
    /// The bytes of tunnel data read after a `deaf_tunnel` ended.
    pub tunnel_taken: usize,
    /// Set: a `connect` is not answered; the connection is handed to the test, which answers
    /// and speaks the guest's frames itself, and holds it until it drops the sender beside it.
    pub tunnel_to: Option<std::sync::mpsc::Sender<(std::os::unix::net::UnixStream, std::sync::mpsc::Sender<()>)>>,
    /// Set: a command's follow answers a `ty::ERROR` frame whose payload is not
    /// `proto::Error` JSON (a guest's `error` frame the broker cannot read), instead of the
    /// command's `exit`.
    pub stream_bad_error: bool,
    /// Set: the next command is oom-killed while it runs (`oom: true`).
    pub oom_next: bool,
    /// Set: the next detached command ends as one whose log reached the
    /// agent's cap (`capped: true`) with its own exit.
    pub capped_next: bool,
    /// Set: the default program's `é` is split across two frames.
    pub split_utf8: bool,
    /// Plain execs in flight (the connection is their life), by handle.
    pub plain: BTreeMap<u64, Cmd>,
    /// Guest Unix socket paths (`/run/...` or `/work/...`) mapped to host test sockets.
    pub unix_targets: BTreeMap<String, std::path::PathBuf>,
    /// Set: the next `connect` frame is refused with `code::REFUSED`.
    pub refuse_next_connect: bool,
    /// Set: the next `PUT /v1/vms/{id}/grants` fails with 500 `internal`.
    pub fail_grants: bool,
    /// A deadline earlier than the guest's own is refused, as one that has passed is.
    pub deadline_only_later: bool,
    /// Set: a `PUT /v1/vms/{id}/grants` carrying `revoke` is refused as a runner from before the
    /// field is (proposal 0013; `deny_unknown_fields`): 400 `bad_request`, in serde's words, before
    /// anything else of the body is read. A call without the field is served as ever.
    pub older_grants: bool,
    /// Set: after so many stops more, each one ends its guest and answers 500 `internal`, as the
    /// runner's whose disk the drive did not take.
    pub unwritten_stops_after: Option<usize>,
    /// Set: the next `POST /v1/vms/{id}/start` boots the VM and then fails with 500.
    pub fail_start_after_boot: bool,
    /// The consoles deleted guests' deletes kept, by id (the runner's pool).
    pub kept: BTreeMap<String, KeptConsole>,
    /// Set: a console is sent in pieces of this many bytes, each its own chunk (0: one).
    pub console_piece: usize,
    /// Set: a console's body breaks off after its first piece.
    pub console_break: bool,
    /// HS-88: the image the health names and each boot records on its guest; None leaves the
    /// health's field null and the guest's `image` null.
    pub image: Option<String>,
    /// What the health says its architecture is; None leaves the field out.
    pub arch: Option<String>,
    /// What the health says its image was built without; None leaves the field out.
    pub image_without: Option<Value>,
    /// Set: the seal path answers 404 `not_found`, as a runner older than the seal does.
    pub no_seal: bool,
    /// Set: the next seal marks the guest sealed, then answers 500 `internal` (a lost answer).
    pub seal_fails_after_marking: bool,
    /// Set: the next seal answers this status and code, and seals nothing.
    pub seal_error: Option<(u16, &'static str)>,
    /// Guests left out of `GET /v1/vms`, but found by their own `GET`.
    pub unlisted: std::collections::HashSet<String>,
    /// Guests `GET /v1/vms` shows `stopped` while their own `GET` tells the truth (a list
    /// read before a resume, as the sweep's may be: SEC-STATE-01).
    pub listed_stopped: std::collections::HashSet<String>,
    /// Guests `stopping` whose end was interrupted: a stop takes it up and finishes it, as the
    /// runner's does (runtime.rs `stop`). Any other guest `stopping` refuses a stop (`conflict`).
    pub end_interrupted: std::collections::HashSet<String>,
    /// How long a stop and a read of the counts wait for a guest `stopping` to end. Short, for the
    /// tests that leave one so; a test that ends it sets it long.
    pub end_wait_ms: u64,
    /// Guests with a start still waiting for their turn: a `GET` shows them `stopped`, and a stop,
    /// which waits for the same turn, comes after that start (runtime.rs `turn_of`).
    pub start_queued: std::collections::HashSet<String>,
    /// Set: every `conflict` says this reason instead of its own (HS-272); null leaves the field
    /// out, as a runner from before the reasons does.
    pub conflict_reason: Option<Value>,
    /// The `GET /v1/vms/{id}` of these guests answers this status and code instead.
    pub get_fails: BTreeMap<String, (u16, &'static str)>,
    /// Set: every `POST /v1/vms` waits for a notification on it before it does anything;
    /// `creates_held` counts those waiting.
    pub hold_create: Option<std::sync::Arc<tokio::sync::Notify>>,
    pub creates_held: usize,
    /// Each hold is taken by the first request whose `"<METHOD> <path>?<query> <body>"`
    /// contains its key: that request is applied at once, `reached` is notified, and its answer
    /// is held until `open` is notified. The others are served.
    pub holds: Vec<Hold>,
    /// Set: the next request whose `"<METHOD> <path>?<query> <body>"` contains the key is
    /// answered its status, its head and half its body, and the rest never comes (the
    /// connection is held open): a runner that stalls in its answer's body.
    pub stall_body: Option<String>,
    n: AtomicU64,
}

/// A request's answer held (`Fake::holds`).
#[derive(Clone)]
pub struct Hold {
    pub key: String,
    pub reached: Arc<tokio::sync::Notify>,
    pub open: Arc<tokio::sync::Notify>,
}

impl Hold {
    pub fn new(key: impl Into<String>) -> Hold {
        Hold { key: key.into(), reached: Default::default(), open: Default::default() }
    }
}

impl Default for Fake {
    fn default() -> Self {
        Fake {
            vms: BTreeMap::new(),
            requests: vec![],
            frames: vec![],
            limits: Limits::default(),
            kvm: Some(true),
            connection_audit: Some(true),
            share_base_image: Some(true),
            guest_cache_keep: Some(true),
            own: Own::Take,
            fail_next: None,
            fail_next_raw: None,
            fail_on: None,
            away: false,
            delay: vec![],
            end_before: None,
            lose_reply: None,
            frame_delay: vec![],
            boot_ms: 0,
            boot_fail: false,
            end_wait_ms: 100,
            work: "rw".into(),
            cpu_usec: 1_433_000,
            cpu_unread: false,
            duration_ms: 7498,
            ingress_bytes: 12360,
            egress_bytes: 7555,
            names: json!({
                "github.com": {"granted": 2, "refused": {}},
                "pastebin.com": {"granted": 0, "refused": {"not_allowed": 1}},
            }),
            disk_used_bytes: 183_500_800,
            mem_available_bytes: 812_851_200,
            mem_peak_bytes: None,
            cpu_wait_usec: None,
            host_cpu_wait_percent: None,
            pong_ms: 0,
            cmd_exit: 3,
            stdout_bytes: 0,
            slow_ms: 0,
            sleep_unit_ms: 100,
            release: false,
            programs: BTreeMap::new(),
            keep_cmds: 64,
            disk_full: false,
            fail_spawn: false,
            hang_up_on_exec: false,
            ready_v: None,
            unknown_frame: None,
            silent_ready: false,
            silent_started: false,
            silent_kill: false,
            silent_put: false,
            release_puts: false,
            put_io_error: false,
            cut_frame: None,
            silent_wait: false,
            break_wait: false,
            silent_waits: 0,
            mute_kill: false,
            chatty_wait: false,
            get_fault: None,
            waits_held: 0,
            kill_ignored: false,
            silent_ready_after_started: false,
            silent_ready_after_kill: false,
            follow_frame_delay_ms: 0,
            stalled_follow_after_exit: None,
            stream_bad_error: false,
            attach_size_pad: 0,
            attached_running_lie: false,
            stalled_snapshot: None,
            deaf_after_ready: false,
            deaf_tunnel: false,
            tunnel_taken: 0,
            tunnel_to: None,
            oom_next: false,
            capped_next: false,
            split_utf8: false,
            plain: BTreeMap::new(),
            unix_targets: BTreeMap::new(),
            refuse_next_connect: false,
            deadline_only_later: false,
            fail_grants: false,
            older_grants: false,
            unwritten_stops_after: None,
            fail_start_after_boot: false,
            kept: BTreeMap::new(),
            console_piece: 0,
            console_break: false,
            image: None,
            arch: None,
            image_without: None,
            no_seal: false,
            seal_fails_after_marking: false,
            seal_error: None,
            unlisted: Default::default(),
            listed_stopped: Default::default(),
            end_interrupted: Default::default(),
            start_queued: Default::default(),
            conflict_reason: None,
            get_fails: BTreeMap::new(),
            hold_create: None,
            creates_held: 0,
            holds: vec![],
            stall_body: None,
            n: AtomicU64::new(0),
        }
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

impl Fake {
    pub fn next(&self) -> u64 {
        self.n.fetch_add(1, Ordering::SeqCst)
    }

    /// A guest ended on its own (the kernel panicked, say): stopped, its
    /// usage in `last_end`, its running commands lost at the next boot.
    pub fn crash(&mut self, id: &str) {
        self.tick();
        if self.vms.get(id).is_some_and(|v| v.running()) {
            let u = self.usage_values();
            end_vm(self.vms.get_mut(id).unwrap(), "crash", &u);
        }
    }

    /// The host's OOM killer killed the guest's VMM: stopped, its end `out_of_memory`, as a
    /// runner that read its cgroup's `memory.events` says it.
    pub fn out_of_memory(&mut self, id: &str) {
        self.tick();
        if self.vms.get(id).is_some_and(|v| v.running()) {
            let u = self.usage_values();
            end_vm(self.vms.get_mut(id).unwrap(), "out_of_memory", &u);
        }
    }

    pub fn halt(&mut self, id: &str) {
        self.tick();
        if self.vms.get(id).is_some_and(|v| v.running()) {
            let u = self.usage_values();
            end_vm(self.vms.get_mut(id).unwrap(), "halt", &u);
        }
    }

    /// The guest's deadline ran out: stopped, its end a `deadline`, as `tick` ends a
    /// guest the wall clock has past one. A test ends a guest this way to be sure of
    /// the moment, on any machine: no deadline of its own to race.
    pub fn deadline(&mut self, id: &str) {
        self.tick();
        if self.vms.get(id).is_some_and(|v| v.running()) {
            let u = self.usage_values();
            end_vm(self.vms.get_mut(id).unwrap(), "deadline", &u);
        }
    }

    /// The runner restarted: every guest that ran is stopped, `runner_restart`, its names and
    /// caps lost with the runner (`counts_lost`, HS-59), as the real one records them.
    pub fn restart(&mut self) {
        self.tick();
        let u = self.usage_values();
        for vm in self.vms.values_mut().filter(|v| v.running()) {
            end_vm(vm, "runner_restart", &u);
            let usage = &mut vm.last_end.as_mut().unwrap()["usage"];
            usage["names"] = json!({});
            usage.as_object_mut().unwrap().remove("caps");
            usage["counts_lost"] = json!(true);
        }
    }

    /// What a session's end reports, as every end reports the same.
    pub(crate) fn usage_values(&self) -> Usage {
        ((!self.cpu_unread).then_some(self.cpu_usec), self.duration_ms, self.egress_bytes, self.ingress_bytes, self.names.clone(), self.mem_peak_bytes, self.cpu_wait_usec)
    }

    /// Deadlines pass: a running guest past its deadline is ended.
    pub fn tick(&mut self) {
        let t = now_ms();
        let ids: Vec<String> = self
            .vms
            .iter()
            .filter(|(_, v)| v.running() && v.deadline_ms.is_some_and(|d| d <= t))
            .map(|(id, _)| id.clone())
            .collect();
        let u = self.usage_values();
        for id in ids {
            end_vm(self.vms.get_mut(&id).unwrap(), "deadline", &u);
        }
    }

    /// The sum of every guest's disk size, running or stopped.
    fn disks_bytes(&self) -> i64 {
        self.vms.values().map(|v| v.disk_mib << 20).sum()
    }

    fn free(&self) -> i64 {
        self.limits.state_free_bytes - self.disks_bytes()
    }

    /// The guests that are not stopped, `but` this one: each holds a slot and its memory.
    fn up(&self, but: &str) -> usize {
        self.vms.iter().filter(|(id, v)| *id != but && v.state != "stopped").count()
    }

    /// As the runner's `check_space` (runtime.rs), in its order: a disk of `mib` that grows by, or
    /// is new for, `delta_mib`. The reserve is asked of what is free before it, whatever its size.
    fn check_space(&self, call: &str, delta_mib: i64, mib: i64) -> Result<(), Response> {
        let max = self.limits.disks_max_bytes;
        if (mib << 20) > max {
            return Err(over_limit(call, "disks_max_bytes", max, mib << 20, 0));
        }
        if self.free() < self.limits.state_reserve_bytes {
            return Err(error(StatusCode::TOO_MANY_REQUESTS, "limit", &format!("the state filesystem has {} bytes free, under its reserve", self.free())));
        }
        let sum = self.disks_bytes() + (delta_mib << 20);
        if sum > max {
            return Err(disks_full(StatusCode::TOO_MANY_REQUESTS, sum, max));
        }
        Ok(())
    }

    /// Boots a guest: the filesystem resized to its disk, the commands of
    /// the last session lost, the deadline taken. The caller waits for
    /// `boot_ms` before answering, as the runner waits for `ready`.
    #[allow(clippy::too_many_arguments)]
    fn boot(
        &mut self,
        id: &str,
        vcpus: i64,
        mem_mib: i64,
        names: Vec<String>,
        any_name: bool,
        deadline_ms: Option<i64>,
        opts: BootOpts,
    ) -> Result<(), Response> {
        let t = now_ms();
        let lim = self.limits.clone();
        if vcpus > lim.vcpus_max {
            return Err(over_limit("start", "vcpus_max", lim.vcpus_max, 0, 0));
        }
        if mem_mib > lim.mem_mib_max {
            return Err(over_limit("start", "mem_mib_max", lim.mem_mib_max, 0, 0));
        }
        let cost = mem_mib + 192;
        if cost > 3584 {
            return Err(over_limit("start", "mem_budget_mib", 3584, cost, mem_mib));
        }
        if self.up(id) >= lim.slots {
            return Err(error(StatusCode::TOO_MANY_REQUESTS, "limit", "no slot free"));
        }
        // As the runner: a session starts at each boot, and runs at most `max_lifetime_secs` from it.
        // A deadline of None is `"none"`, taken only with `no_end`.
        let max = lim.max_lifetime_secs * 1000;
        if deadline_ms.is_some_and(|d| d <= t) {
            return Err(deadline_in_the_past());
        }
        if !lim.no_end && deadline_ms.is_none_or(|d| d > t + max) {
            return Err(over_limit("start", "max_lifetime_secs", lim.max_lifetime_secs, 0, 0));
        }
        let image = self.image.clone();
        let vm = self.vms.get_mut(id).unwrap();
        // As the runner: each boot records the image it booted from.
        vm.image = image;
        for c in vm.ws.cmds.values_mut().filter(|c| c.running()) {
            c.exit = Some(json!({"exit_code": null, "lost": true, "ended_ms": t}));
        }
        vm.fs_mib = vm.disk_mib;
        vm.state = "running".into();
        vm.vcpus = vcpus;
        vm.mem_mib = mem_mib;
        vm.names = names;
        vm.any_name = any_name;
        vm.session_start_ms = Some(t);
        vm.started_ms = Some(t);
        vm.deadline_ms = deadline_ms;
        vm.no_end = deadline_ms.is_none();
        vm.cpu_so_far = None;
        vm.boot_ms = Some(self.boot_ms as i64);
        vm.work = self.work.clone();
        vm.daemon_entrypoint = opts.daemon_entrypoint;
        vm.bundle = opts.bundle;
        vm.cap_enabled = opts.cap_enabled;
        vm.principal = opts.principal;
        vm.grants = opts.grants;
        vm.own = opts.own;
        vm.audit_connections = opts.audit_connections;
        Ok(())
    }

    /// What a running guest's end reports, as the runner's stop answer. A guest whose end was
    /// interrupted (`end_interrupted`) has it taken up and finished.
    pub(crate) fn stop_vm(&mut self, id: &str) {
        self.tick();
        if self.vms.get(id).is_some_and(|v| v.running()) || self.end_interrupted.remove(id) {
            let u = self.usage_values();
            end_vm(self.vms.get_mut(id).unwrap(), "halt", &u);
        }
    }

    fn program(&self, argv: &[String]) -> Program {
        let line = argv.join(" ");
        let scripted = self
            .programs
            .iter()
            .filter(|(k, _)| line.as_str() == k.as_str() || line.starts_with(&format!("{k} ")))
            .max_by_key(|(k, _)| k.len())
            .map(|(_, p)| p.clone());
        if let Some(p) = scripted {
            return p;
        }
        // The create's git: the clone of no revision or a name, and the four steps a full
        // commit id takes (`hostsided::rules::GitSource::steps`), each a clone's success.
        let create_git = |argv: &[String]| {
            argv.first().map(String::as_str) == Some("git")
                && (argv.get(1).map(String::as_str) == Some("clone")
                    || (argv.get(1).map(String::as_str) == Some("-C")
                        && argv.get(2).map(String::as_str) == Some("/work/sandbox")
                        && matches!(argv.get(3).map(String::as_str), Some("init" | "remote" | "fetch" | "switch"))))
        };
        match argv.first().map(String::as_str) {
            // A command a test needs to find still running, however slow the machine: it ends
            // when it is killed. A numbered sleep is for a test that waits for the end.
            Some("sleep") if argv.get(1).map(String::as_str) == Some("infinity") => Program::Never,
            Some("sleep") => Program::Sleep {
                ms: argv.get(1).and_then(|n| n.parse::<u64>().ok()).unwrap_or(1) * self.sleep_unit_ms,
                stdout: b"detached\n".to_vec(),
                exit: 0,
            },
            Some("git") if create_git(argv) => {
                Program::Instant { stderr: vec![], stdout: vec![b"Cloning into '/work/sandbox'...\n".to_vec()], exit: 0 }
            }
            Some("mkdir") => Program::Instant { stderr: vec![], stdout: vec![], exit: 0 },
            Some("yes") if self.stdout_bytes > 0 => Program::Instant {
                stderr: vec![],
                stdout: vec![vec![b'x'; self.stdout_bytes]],
                exit: self.cmd_exit,
            },
            Some("yes") => Program::Never,
            // More than a client's socket holds, then nothing until it is killed.
            Some("flood") => Program::Outlived { stdout: vec![b'x'; 8 << 20], exit: 0 },
            _ if self.slow_ms > 0 => Program::Slow { every_ms: self.slow_ms, lines: 2, exit: 0 },
            _ => {
                let stdout = if self.stdout_bytes > 0 {
                    vec![vec![b'x'; self.stdout_bytes]]
                } else if self.split_utf8 {
                    // "é\n" as [0xC3] and [0xA9, 0x0A]: a character cut in two.
                    vec![vec![0xC3], vec![0xA9, 0x0A]]
                } else {
                    vec![b"out\n".to_vec()]
                };
                Program::Instant { stderr: vec![b"err\n".to_vec()], stdout, exit: self.cmd_exit }
            }
        }
    }
}

/// A session's end as the fake reports it: CPU, duration, bytes, names, peak memory, wait for a core.
pub(crate) type Usage = (Option<i64>, i64, i64, i64, Value, Option<u64>, Option<i64>);

/// Ends a running guest: its usage recorded, its running commands lost.
pub(crate) fn end_vm(vm: &mut Vm, reason: &str, u: &Usage) {
    let (cpu_usec, duration_ms, egress_bytes, ingress_bytes, names, mem_peak_bytes, cpu_wait_usec) = u;
    let t = now_ms();
    let mut usage = json!({
        "cpu_usec": cpu_usec,
        "mem_peak_bytes": mem_peak_bytes,
        "duration_ms": duration_ms,
        "egress_bytes": egress_bytes,
        "ingress_bytes": ingress_bytes,
        "names": names,
    });
    if let Some(wait) = cpu_wait_usec {
        usage["cpu_wait_usec"] = json!(wait);
    }
    if !vm.next_caps.is_null() {
        usage["caps"] = vm.next_caps.clone();
    }
    if vm.next_counts_lost {
        usage["counts_lost"] = json!(true);
    }
    vm.last_end = Some(json!({
        "reason": reason, "at_ms": t,
        "usage": usage,
    }));
    vm.state = "stopped".into();
    for s in vm.tunnels.drain(..) {
        let _ = s.shutdown(std::net::Shutdown::Both);
    }
    for cmd in vm.ws.cmds.values_mut().filter(|c| c.running()) {
        cmd.exit = Some(json!({"exit_code": null, "lost": true, "ended_ms": t}));
        cmd.wake.1.notify_all();
    }
}

fn error(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({"error": {"code": code, "message": message}}))).into_response()
}

fn deadline_in_the_past() -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": {"code": "bad_request", "message": "the deadline is in the past", "reason": "deadline_in_the_past"}}))).into_response()
}

/// A refusal with the reason word of the runner's total-disk `limit` (HS-232): the same
/// body the real runner sends, which the broker reads to answer in the disks' words.
fn disks_full(status: StatusCode, sum: i64, max: i64) -> Response {
    (status, Json(json!({"error": {"code": "limit", "message": format!("the disks would hold {} bytes, over disks_max_bytes ({max})", sum), "reason": "disks_full"}}))).into_response()
}

/// The runner's refusals, one row each: the call, the guest's state or what else is refused of it,
/// and the answer. The runner's own test (`every_listed_refusal_is_the_runners`,
/// crates/runner/tests/api.rs) holds each row to the real one's body; the fake answers from the
/// rows, and tests/refusals.rs holds it to choosing the right one.
pub fn refusals() -> &'static [Value] {
    static ROWS: std::sync::OnceLock<Vec<Value>> = std::sync::OnceLock::new();
    ROWS.get_or_init(|| serde_json::from_str(include_str!("../../../runner/tests/refusals.json")).unwrap())
}

/// The listed refusal of `call` over `limit`, but a disk's as it lies ([`disk_too_big`]): `actual`
/// and `asked` are for the message alone.
fn over_limit(call: &str, limit: &str, max: i64, actual: i64, asked: i64) -> Response {
    let row = refusals().iter().find(|r| r["code"] != "disk_too_big" && r["limit"] == limit && r["calls"].as_array().is_some_and(|c| c.iter().any(|c| c == call))).unwrap_or_else(|| panic!("no refusal listed for {call} over {limit}"));
    (StatusCode::from_u16(row["status"].as_u64().unwrap() as u16).unwrap(), Json(over_body(row, max, actual, asked))).into_response()
}

/// A listed refusal over a limit, its numbers filled in: the runner's test holds the same to the
/// real one's.
fn over_body(row: &Value, max: i64, actual: i64, asked: i64) -> Value {
    let message = row["message"].as_str().unwrap().replace("{max}", &max.to_string()).replace("{actual}", &actual.to_string()).replace("{asked}", &asked.to_string());
    let mut e = json!({"code": row["code"], "message": message, "limit": row["limit"], "max": max});
    if row["code"] == "disk_too_big" {
        e["actual"] = json!(actual);
    }
    json!({"error": e})
}

/// The body of a start's `disk_too_big`, for a test to answer with (`Fake::fail_on`): the fake
/// grows no disk outside its own calls.
pub fn disk_too_big(actual_mib: i64, max_mib: i64) -> Value {
    over_body(refusals().iter().find(|r| r["code"] == "disk_too_big").unwrap(), max_mib, actual_mib, 0)
}

/// The listed `conflict` of `call` at this guest, its reason as `said` has it
/// ([`Fake::conflict_reason`]).
fn conflict(said: &Option<Value>, call: &str, guest: &str) -> Response {
    let row = refusals().iter().find(|r| r["call"] == call && r["guest"] == guest).unwrap_or_else(|| panic!("no refusal listed for {call} at {guest}"));
    let mut e = json!({"code": row["code"], "message": row["message"], "reason": said.as_ref().unwrap_or(&row["reason"])});
    if e["reason"].is_null() {
        e.as_object_mut().unwrap().remove("reason");
    }
    (StatusCode::from_u16(row["status"].as_u64().unwrap() as u16).unwrap(), Json(json!({"error": e}))).into_response()
}

/// A refusal, as a handler's answer.
fn refuse(status: StatusCode, code: &str, message: &str) -> Result<Response, Response> {
    Err(error(status, code, message))
}

fn ok(v: Value) -> Result<Response, Response> {
    Ok(Json(v).into_response())
}

fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    (1..=40).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// A name as the proxy takes it: a hostname with at least one dot, or
/// `*.suffix` (a hostname with a dot after the star), never an address literal.
fn valid_name(n: &str) -> bool {
    let n = n.strip_prefix("*.").unwrap_or(n);
    let labels: Vec<&str> = n.split('.').collect();
    !n.is_empty()
        && n.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.bytes().all(|b| b.is_ascii_digit())
        })
        && n.parse::<std::net::IpAddr>().is_err()
}

fn opt_i64(v: &Value, k: &str) -> Option<i64> {
    v.get(k)?.as_i64()
}

/// A create's or a start's `deadline_ms`: a number, or `"none"` (None), as the runner reads it.
fn want_deadline(v: &Value) -> Result<Option<i64>, Response> {
    match v.get("deadline_ms") {
        Some(Value::String(w)) if w == "none" => Ok(None),
        _ => want_i64(v, "deadline_ms").map(Some),
    }
}

fn want_i64(v: &Value, k: &str) -> Result<i64, Response> {
    v.get(k)
        .and_then(Value::as_i64)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "bad_request", &format!("{k} is missing or not an integer")))
}

/// The names and the any-name flag of a create, a start or a names call.
fn want_names(v: &Value) -> Result<(Vec<String>, bool), Response> {
    let names = match v.get("names") {
        Some(Value::Array(a)) => a
            .iter()
            .map(|n| n.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| error(StatusCode::BAD_REQUEST, "bad_request", "names must be strings"))?,
        None => vec![],
        Some(_) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "names must be an array")),
    };
    if names.iter().any(|n| !valid_name(n)) {
        return Err(error(StatusCode::BAD_REQUEST, "bad_request", "a name is not a hostname the proxy takes"));
    }
    let any = v.get("any_name").and_then(Value::as_bool).unwrap_or(false);
    Ok((names, any))
}

struct BootOpts {
    daemon_entrypoint: Option<String>,
    bundle: Option<String>,
    cap_enabled: bool,
    principal: Option<Value>,
    grants: Option<Value>,
    audit_connections: bool,
    /// The client's own capabilities the call carried (proposal 0013), unread.
    own: Option<Value>,
}

/// A body carrying `own_grants` (HS-206) under `Own::Older`: refused as a runner from before the
/// field refuses it, in serde's words.
fn older_own_grants(f: &FakeRef, jb: &Value) -> Result<(), Response> {
    if jb.get("own_grants").is_some() && f.lock().unwrap().own == Own::Older {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "the body: Failed to deserialize the JSON body into the target type: unknown field `own_grants`, expected one of `grants`, `revoke`",
        ));
    }
    Ok(())
}

/// A create's or a start's `own` under the knob `Fake::own` (proposal 0013), before anything
/// else of the body is read: a runner from before the field refuses the call at its shape.
/// `Take` leaves the field to `want_boot_opts`, judged as the runner judges it.
fn own_part(f: &FakeRef, jb: &Value) -> Result<(), Response> {
    // `share_base_image`: a runner from before it refuses the field at its shape; a Mac's,
    // which knows it and cannot, in its own words.
    if jb.get("share_base_image").is_some() {
        match f.lock().unwrap().share_base_image {
            None => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "the body: Failed to deserialize the JSON body into the target type: unknown field `share_base_image`, expected one of `id`, `vcpus`")),
            Some(false) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "share_base_image: this runner cannot boot a guest from a shared image")),
            Some(true) => {}
        }
    }
    // `guest_cache_keep_mib`, the same way.
    if jb.get("guest_cache_keep_mib").is_some() {
        match f.lock().unwrap().guest_cache_keep {
            None => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "the body: Failed to deserialize the JSON body into the target type: unknown field `guest_cache_keep_mib`, expected one of `id`, `vcpus`")),
            Some(false) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "guest_cache_keep_mib: this runner cannot boot a guest with it")),
            Some(true) => {}
        }
    }
    if jb.get("own").is_none() {
        return older_own_grants(f, jb);
    }
    match f.lock().unwrap().own.clone() {
        Own::Take => Ok(()),
        Own::Older => Err(error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "the body: Failed to deserialize the JSON body into the target type: unknown field `own`, expected one of `id`, `vcpus`, `mem_mib`, `disk`, `names`, `any_name`, `deadline_ms`, `daemon_entrypoint`, `bundle`, `cap_enabled`, `principal`, `grants`, `audit_connections`",
        )),
        Own::Refused { r#where, word } => {
            let e = json!({
                "code": "own_refused",
                "message": "capability registration failed: the gateway refused the sandbox's own capabilities",
                "where": r#where,
                "word": word,
            });
            Err((StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response())
        }
    }
}

fn want_boot_opts(v: &Value) -> Result<BootOpts, Response> {
    // As the real runner (deny_unknown_fields): the withdrawn key is refused.
    if v.get("daemon_isolation").is_some() {
        return Err(error(StatusCode::BAD_REQUEST, "bad_request", "unknown field `daemon_isolation`"));
    }
    let daemon_entrypoint = match v.get("daemon_entrypoint") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "daemon_entrypoint must be a string")),
    };
    let bundle = match v.get("bundle") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "bundle must be a string")),
    };
    let cap_enabled = match v.get("cap_enabled") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "cap_enabled must be a boolean")),
    };
    let principal = match v.get("principal") {
        None | Some(Value::Null) => None,
        Some(o) if o.is_object() => Some(o.clone()),
        Some(_) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "principal must be an object")),
    };
    let grants = match v.get("grants") {
        None | Some(Value::Null) => None,
        Some(o) if o.is_object() => Some(o.clone()),
        Some(_) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "grants must be an object")),
    };
    // HS-111: as the real runner, `audit_connections` is a boolean, false when absent. (A
    // runner from before would refuse the field; `want_boot_opts` is not that runner: the
    // broker's own rule, never to send it to one whose health did not say it keeps records,
    // is what the skew tests check, through the recorded body.)
    let audit_connections = match v.get("audit_connections") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "audit_connections must be a boolean")),
    };
    // Proposal 0013, as the runner: an object, or absent; anything else given (`null` included)
    // is `bad_request`, and it goes only with `cap_enabled` (crates/runner/src/api.rs,
    // `own_part` and `resolve_cap_opts`).
    let own = match v.get("own") {
        None => None,
        Some(o @ Value::Object(_)) => Some(o.clone()),
        Some(_) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "own must be a JSON object")),
    };
    if own.is_some() && !cap_enabled {
        return Err(error(StatusCode::BAD_REQUEST, "bad_request", "own requires cap_enabled"));
    }
    Ok(BootOpts {
        daemon_entrypoint,
        bundle,
        cap_enabled,
        principal,
        grants,
        audit_connections,
        own,
    })
}

/// Removes what earlier runs of this helper left in the temp dir: a directory
/// named exactly `{prefix}<pid>-<n>` whose pid is no longer a running process.
/// Anything else, and anything of a live pid (this one included), stays.
/// Without procfs (another OS, a stripped container) every pid would look dead,
/// so then nothing is swept.
fn sweep_dead_runs(prefix: &str) {
    if !std::path::Path::new("/proc/self").exists() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(prefix)) else { continue };
        let Some((pid, n)) = rest.split_once('-') else { continue };
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if !digits(pid) || !digits(n) || std::path::Path::new("/proc").join(pid).exists() {
            continue;
        }
        let _ = std::fs::remove_dir_all(entry.path());
    }
}

/// Starts the fake on a fresh Unix socket; the path is the broker's `[runners.*].socket`.
pub async fn start_fake() -> (FakeRef, std::path::PathBuf) {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    static SWEEP: std::sync::Once = std::sync::Once::new();
    // The directories are never removed (the callers get only the path), so a
    // run clears the ones earlier runs left, once per process.
    SWEEP.call_once(|| sweep_dead_runs("sbx-runner-"));
    let f: FakeRef = Arc::new(Mutex::new(Fake::default()));
    let dir = std::env::temp_dir().join(format!(
        "sbx-runner-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("api.sock");
    let l = tokio::net::UnixListener::bind(&path).unwrap();
    let router = Router::new()
        .route("/v1/vms/{id}/open", axum::routing::post(open))
        .fallback(handle)
        .layer(DefaultBodyLimit::max(1 << 20))
        .with_state(f.clone());
    tokio::spawn(async move { axum::serve(l, router).await });
    (f, path)
}

async fn handle(
    State(f): State<FakeRef>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let key = format!("{method} {uri} {}", String::from_utf8_lossy(&body));
    let (delay, hold, stall, lost) = {
        let mut g = f.lock().unwrap();
        if g.end_before.as_ref().is_some_and(|(k, _)| key.contains(k.as_str())) {
            let (_, id) = g.end_before.take().unwrap();
            g.crash(&id);
        }
        let lost = g.lose_reply.as_ref().is_some_and(|k| key.contains(k.as_str()));
        if lost {
            g.lose_reply = None;
        }
        let delay = g.delay.iter().find(|(k, _)| key.contains(k.as_str())).map(|d| d.1);
        let hold = g.holds.iter().position(|h| key.contains(h.key.as_str())).map(|i| g.holds.remove(i));
        let stall = g.stall_body.as_ref().is_some_and(|k| key.contains(k.as_str()));
        if stall {
            g.stall_body = None;
        }
        (delay, hold, stall, lost)
    };
    let r = answer(&f, method, uri, headers, body).await;
    let r = r.unwrap_or_else(|r| r);
    if let Some(ms) = delay {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    if let Some(h) = hold {
        h.reached.notify_one();
        h.open.notified().await;
    }
    if stall {
        return stalled(r).await;
    }
    if lost {
        return broken_off(r);
    }
    r
}

/// Waits on the hold whose key is `key`, if there is one.
async fn held(f: &FakeRef, key: &str) {
    let hold = {
        let mut g = f.lock().unwrap();
        g.holds.iter().position(|h| h.key == key).map(|i| g.holds.remove(i))
    };
    if let Some(h) = hold {
        h.reached.notify_one();
        h.open.notified().await;
    }
}

/// The answer's status, its head and half its body; the rest never comes.
async fn stalled(r: Response) -> Response {
    let (mut parts, body) = r.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap_or_default();
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    let half = bytes.slice(..bytes.len() / 2);
    let s = futures_util::stream::once(async move { Ok::<_, std::io::Error>(half) }).chain(futures_util::stream::pending());
    Response::from_parts(parts, axum::body::Body::from_stream(s))
}

/// The answer's status and head; its body breaks off before a byte.
fn broken_off(r: Response) -> Response {
    let (mut parts, _) = r.into_parts();
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    let s = futures_util::stream::iter([Err::<Bytes, _>(std::io::Error::other("the reply is lost"))]);
    Response::from_parts(parts, axum::body::Body::from_stream(s))
}

fn request_id(headers: &HeaderMap) -> Option<String> {
    headers.get("broker-request-id").and_then(|v| v.to_str().ok()).map(str::to_string)
}

fn record(f: &mut Fake, method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) {
    f.requests.push(Recorded {
        method: method.to_string(),
        path: uri.path().to_string(),
        query: uri.query().unwrap_or("").to_string(),
        body: body.to_vec(),
        request_id: request_id(headers),
        upgrade: headers.get("upgrade").and_then(|v| v.to_str().ok()).map(str::to_string),
    });
}

async fn answer(f: &FakeRef, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Result<Response, Response> {
    let said = {
        let mut g = f.lock().unwrap();
        g.tick();
        record(&mut g, &method, &uri, &headers, &body);
        if g.away {
            return Ok((StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": {"code": "unavailable"}}))).into_response());
        }
        let key = format!("{method} {} {}", uri.path(), String::from_utf8_lossy(&body));
        if g.fail_on.as_ref().is_some_and(|(k, _, _)| key.contains(k.as_str())) {
            let (_, st, b) = g.fail_on.take().unwrap();
            return Ok((StatusCode::from_u16(st).unwrap(), Json(b)).into_response());
        }
        if let Some((st, b)) = g.fail_next.take() {
            let mut r = (StatusCode::from_u16(st).unwrap(), Json(b)).into_response();
            r.headers_mut().insert("set-cookie", "leak=1".parse().unwrap());
            return Ok(r);
        }
        if let Some((st, b)) = g.fail_next_raw.take() {
            let mut r = (StatusCode::from_u16(st).unwrap(), b).into_response();
            r.headers_mut().insert("content-type", "text/plain".parse().unwrap());
            return Ok(r);
        }
        g.conflict_reason.clone()
    };
    if body.len() > 64 << 10 {
        return refuse(StatusCode::BAD_REQUEST, "bad_request", "bodies are at most 64 KiB");
    }
    let jb: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let segs: Vec<&str> = uri.path().trim_start_matches('/').split('/').collect();
    match (method.as_str(), segs.as_slice()) {
        ("GET", ["v1", "health"]) => {
            let g = f.lock().unwrap();
            let up = g.up("");
            let mut body = json!({
                "version": 1, "running": up, "slots_free": g.limits.slots.saturating_sub(up),
                "state_free_bytes": g.free().max(0), "disks_bytes": g.disks_bytes(),
                "mem_available_bytes": 8_i64 << 30,
                // A budget of 3584 MiB, each guest not stopped taking 704 (512 and the overheads).
                "mem_budget_mib": 3584, "mem_budget_free_mib": 3584 - 704 * up as i64,
            });
            // Whether the fake's /dev/kvm is a character device; None leaves the field out, as a runner older than it does.
            if let Some(kvm) = g.kvm {
                body["kvm"] = json!(kvm);
            }
            // As an older runner, which reports none: the key left out when the knob is unset.
            if let Some(image) = &g.image {
                body["image"] = json!(image);
            }
            // HS-257: left out, as an older runner does, when the knob is unset.
            if let Some(arch) = &g.arch {
                body["arch"] = json!(arch);
            }
            if let Some(wait) = &g.host_cpu_wait_percent {
                body["host_cpu_wait_percent"] = wait.clone();
            }
            if let Some(without) = &g.image_without {
                body["image_without"] = without.clone();
            }
            // HS-111: whether the runner keeps connection records; left out as an older runner does.
            if let Some(audit) = g.connection_audit {
                body["connection_audit"] = json!(audit);
            }
            if let Some(share) = g.share_base_image {
                body["share_base_image"] = json!(share);
            }
            if let Some(keep) = g.guest_cache_keep {
                body["guest_cache_keep"] = json!(keep);
            }
            ok(body)
        }
        ("GET", ["v1", "vms", id, "connections"]) => {
            // HS-111: a stopped guest's records; a running one is `conflict`, as the runner's.
            let g = f.lock().unwrap();
            match g.vms.get(*id) {
                Some(vm) if vm.state == "stopped" => ok(vm.connections.clone()),
                Some(vm) => Err(conflict(&said, "connections", &vm.state)),
                None => refuse(StatusCode::NOT_FOUND, "not_found", "no such guest"),
            }
        }
        ("POST", ["v1", "vms"]) => {
            let hold = {
                let mut g = f.lock().unwrap();
                let hold = g.hold_create.clone();
                if hold.is_some() {
                    g.creates_held += 1;
                }
                hold
            };
            if let Some(n) = hold {
                n.notified().await;
                f.lock().unwrap().creates_held -= 1;
            }
            let id = jb["id"].as_str().unwrap_or("").to_string();
            own_part(f, &jb)?;
            if !valid_id(&id) {
                return refuse(StatusCode::BAD_REQUEST, "bad_request", "the id must match ^[a-z0-9][a-z0-9-]{0,39}$");
            }
            let vcpus = want_i64(&jb, "vcpus")?;
            let mem_mib = want_i64(&jb, "mem_mib")?;
            let (names, any_name) = want_names(&jb)?;
            let deadline_ms = want_deadline(&jb)?;
            let boot_opts = want_boot_opts(&jb)?;
            if vcpus <= 0 || mem_mib <= 0 {
                return refuse(StatusCode::BAD_REQUEST, "bad_request", "vcpus and mem_mib are at least 1");
            }
            if vcpus > f.lock().unwrap().limits.vcpus_max {
                let max = f.lock().unwrap().limits.vcpus_max;
                return Err(over_limit("create", "vcpus_max", max, 0, 0));
            }
            if mem_mib > f.lock().unwrap().limits.mem_mib_max {
                let max = f.lock().unwrap().limits.mem_mib_max;
                return Err(over_limit("create", "mem_mib_max", max, 0, 0));
            }
            // Everything under the lock, and no await while it is held: the
            // guest is made (its disk new or a copy), then booted.
            let made: Result<(), Response> = (|| {
                let mut g = f.lock().unwrap();
                if g.vms.contains_key(&id) {
                    return Err(error(StatusCode::CONFLICT, "exists", "a guest of this id exists"));
                }
                // As the runner (docs/runner.md, `POST /v1/vms`; crates/runner/src/runtime.rs,
                // `create`): a `disk` that is not exactly one of its three shapes is `bad_request`,
                // with nothing made. Then the size: a new disk's and a grown copy's judged against
                // `disk_mib_max` (`too_big`), a copy's source looked up (`not_found`); then the
                // room for that size (a single disk over `disks_max_bytes` is `too_big`, an
                // aggregate over it `limit`); then the source's turn held for the copy, a source
                // not stopped (`conflict`) and one larger than a grown copy (`bad_request`).
                let shape = || {
                    error(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        "disk is {\"new_mib\": n}, {\"copy_of\": \"<id>\"} or {\"copy_of\": \"<id>\", \"new_mib\": n}",
                    )
                };
                let Some(Value::Object(d)) = jb.get("disk") else {
                    return Err(shape());
                };
                if d.is_empty() || d.keys().any(|k| k != "new_mib" && k != "copy_of") {
                    return Err(shape());
                }
                let new_mib = match d.get("new_mib") {
                    None => None,
                    Some(v) => Some(v.as_u64().filter(|n| *n <= u64::from(u32::MAX)).ok_or_else(shape)? as i64),
                };
                let copy_of = match d.get("copy_of") {
                    None => None,
                    Some(v) => Some(v.as_str().ok_or_else(shape)?.to_string()),
                };
                let over_max = |n: i64| n > g.limits.disk_mib_max;
                let disk_mib = match (new_mib, &copy_of) {
                    (Some(0), _) => return Err(error(StatusCode::BAD_REQUEST, "bad_request", "disk.new_mib is at least 1")),
                    (Some(n), _) if over_max(n) => {
                        return Err(over_limit("create", "disk_mib_max", g.limits.disk_mib_max, 0, 0));
                    }
                    (n, Some(src)) => {
                        if !valid_id(src) {
                            return Err(error(StatusCode::BAD_REQUEST, "bad_request", "an id is ^[a-z0-9][a-z0-9-]{0,39}$"));
                        }
                        let Some(v) = g.vms.get(src) else {
                            return Err(error(StatusCode::NOT_FOUND, "not_found", "copy_of names no guest"));
                        };
                        n.unwrap_or(v.disk_mib)
                    }
                    (Some(n), None) => n,
                    (None, None) => return Err(shape()),
                };
                g.check_space("create", disk_mib, disk_mib)?;
                let vm = match &copy_of {
                    Some(src) => {
                        // A copy holds the source's turn (its sparse file is read), as the
                        // runner's `cp` does; a sealed one copies.
                        let src = &g.vms[src];
                        if src.state != "stopped" {
                            return Err(conflict(&said, "create", &src.state));
                        }
                        if disk_mib < src.disk_mib {
                            return Err(error(StatusCode::BAD_REQUEST, "bad_request", "the copy is smaller than its source"));
                        }
                        Vm::made(vcpus, mem_mib, disk_mib, src.disk_used_base, clone_ws(&src.ws))
                    }
                    None => Vm::made(vcpus, mem_mib, disk_mib, g.disk_used_bytes, Workspace::default()),
                };
                g.vms.insert(id.clone(), vm);
                Ok(())
            })();
            match made {
                Err(r) => Ok(r),
                Ok(()) => {
                    let result = boot_or_fail(f, &id, vcpus, mem_mib, names, any_name, deadline_ms, boot_opts).await;
                    if result.is_err() {
                        f.lock().unwrap().vms.remove(&id);
                    }
                    result
                }
            }
        }
        ("GET", ["v1", "vms"]) => {
            let g = f.lock().unwrap();
            ok(json!({"vms": g.vms.iter().filter(|(id, _)| !g.unlisted.contains(*id)).map(|(id, v)| {
                let o = v.obj(id);
                match g.listed_stopped.contains(id) {
                    false => o,
                    true => {
                        let mut o = o;
                        o["state"] = json!("stopped");
                        o
                    }
                }
            }).collect::<Vec<_>>()}))
        }
        ("GET", ["v1", "vms", id]) => {
            let g = f.lock().unwrap();
            if let Some((st, code)) = g.get_fails.get(*id) {
                return refuse(StatusCode::from_u16(*st).unwrap(), code, "the fake's GET of this guest fails");
            }
            match g.vms.get(*id) {
                Some(vm) => ok(vm.obj(id)),
                None => refuse(StatusCode::NOT_FOUND, "not_found", "no such guest"),
            }
        }
        ("POST", ["v1", "vms", id, "seal"]) => {
            // HS-88 (docs/runner.md, `POST /v1/vms/{id}/seal`): no body, or `{}`; any field is
            // 400 before anything. A stopped guest is marked; one not stopped is `conflict`;
            // sealing a sealed one is 200 as before.
            let mut g = f.lock().unwrap();
            if g.no_seal {
                return refuse(StatusCode::NOT_FOUND, "not_found", "no such path");
            }
            if !(body.is_empty() || jb.as_object().is_some_and(|o| o.is_empty())) {
                return refuse(StatusCode::BAD_REQUEST, "bad_request", "the seal takes no fields");
            }
            if let Some((st, code)) = g.seal_error.take() {
                return refuse(StatusCode::from_u16(st).unwrap(), code, "the fake's seal fails");
            }
            let lost = std::mem::take(&mut g.seal_fails_after_marking);
            let Some(vm) = g.vms.get_mut(*id) else {
                return refuse(StatusCode::NOT_FOUND, "not_found", "no such guest");
            };
            if vm.state != "stopped" {
                return Err(conflict(&said, "seal", &vm.state));
            }
            vm.sealed = true;
            if lost {
                return refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal", "the answer was lost");
            }
            ok(vm.obj(id))
        }
        ("POST", ["v1", "vms", id, "start"]) => {
            own_part(f, &jb)?;
            let vcpus = want_i64(&jb, "vcpus")?;
            let mem_mib = want_i64(&jb, "mem_mib")?;
            let (names, any_name) = want_names(&jb)?;
            let deadline_ms = want_deadline(&jb)?;
            let boot_opts = want_boot_opts(&jb)?;
            // As the runner (docs/runner.md, *Sealed guests*): the guest; then what is judged of
            // the body alone (the sizes, a deadline already past), for a sealed guest as for any;
            // then a guest not stopped, and a sealed one, are `conflict`; the rest at the boot.
            let checked: Result<(), Response> = {
                let g = f.lock().unwrap();
                let lim = &g.limits;
                match g.vms.get(*id) {
                    None => Err(error(StatusCode::NOT_FOUND, "not_found", "no such guest")),
                    Some(_) if vcpus <= 0 || mem_mib <= 0 => Err(error(StatusCode::BAD_REQUEST, "bad_request", "vcpus and mem_mib are at least 1")),
                    Some(_) if vcpus > lim.vcpus_max => Err(over_limit("start", "vcpus_max", lim.vcpus_max, 0, 0)),
                    Some(_) if mem_mib > lim.mem_mib_max => Err(over_limit("start", "mem_mib_max", lim.mem_mib_max, 0, 0)),
                    Some(_) if deadline_ms.is_some_and(|d| d <= now_ms()) => Err(deadline_in_the_past()),
                    Some(vm) if vm.state != "stopped" => Err(conflict(&said, "start", &vm.state)),
                    Some(vm) if vm.sealed => Err(conflict(&said, "start", "sealed")),
                    Some(_) => Ok(()),
                }
            };
            match checked {
                Err(r) => Ok(r),
                Ok(()) => {
                    let res = boot_or_fail(f, id, vcpus, mem_mib, names, any_name, deadline_ms, boot_opts).await;
                    let fail_after = {
                        let mut g = f.lock().unwrap();
                        std::mem::take(&mut g.fail_start_after_boot)
                    };
                    if res.is_ok() && fail_after {
                        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal", "timed out after boot");
                    }
                    res
                }
            }
        }
        ("POST", ["v1", "vms", id, "stop"]) => {
            // Halt the guest, then wait the halt's grace before answering. An end under way holds
            // the guest's turn, which a stop waits for: it then finds the guest stopped.
            if !f.lock().unwrap().end_interrupted.contains(*id) {
                end_done(f, id).await;
            }
            let stopped: Result<i64, Response> = {
                let mut g = f.lock().unwrap();
                if !g.vms.contains_key(*id) {
                    Err(error(StatusCode::NOT_FOUND, "not_found", "no such guest"))
                } else {
                    g.tick();
                    // As the runner (docs/runner.md, the API table; runtime.rs `stop`): a guest
                    // that is stopped, by its own end or by an earlier stop, is `conflict`; one
                    // whose end was interrupted has it finished, as one running is stopped.
                    if g.start_queued.remove(*id) {
                        let vm = g.vms.get_mut(*id).unwrap();
                        vm.state = "running".into();
                        vm.started_ms = Some(now_ms());
                    }
                    if g.vms[*id].running() || g.end_interrupted.contains(*id) {
                        g.stop_vm(id);
                        Ok(g.boot_ms as i64)
                    } else {
                        Err(conflict(&said, "stop", &g.vms[*id].state))
                    }
                }
            };
            let boot = match stopped {
                Err(r) => return Ok(r),
                Ok(b) => b,
            };
            tokio::time::sleep(std::time::Duration::from_millis(boot as u64)).await;
            let mut g = f.lock().unwrap();
            match g.unwritten_stops_after {
                Some(0) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal", "the guest is stopped, but its disk could not be written to the drive"),
                Some(n) => g.unwritten_stops_after = Some(n - 1),
                None => {}
            }
            ok(g.vms[*id].obj(id))
        }
        ("POST", ["v1", "vms", id, "deadline"]) => {
            let mut g = f.lock().unwrap();
            let t = now_ms();
            let max = g.limits.max_lifetime_secs * 1000;
            let deadline_ms = want_i64(&jb, "deadline_ms")?;
            let only_later = g.deadline_only_later;
            let Some(vm) = g.vms.get_mut(*id) else {
                return refuse(StatusCode::NOT_FOUND, "not_found", "no such guest");
            };
            // As the real runner (runtime.rs `set_deadline`): a deadline in the past first, then
            // only a running guest's deadline moves, and nothing is kept on any other.
            let earlier = only_later && vm.deadline_ms.is_some_and(|d| deadline_ms < d);
            if deadline_ms <= t || earlier {
                return Err(deadline_in_the_past());
            }
            if vm.state != "running" {
                return Err(conflict(&said, "deadline", &vm.state));
            }
            if vm.no_end {
                return refuse(StatusCode::BAD_REQUEST, "bad_request", "the session has no deadline: there is none to move");
            }
            // From the session's own start, as the runner's `check_lifetime`
            // (`session_start_ms`, falling back to the boot's end).
            let start = vm.session_start_ms.or(vm.started_ms);
            if deadline_ms > t + max || start.is_some_and(|s| deadline_ms > s + max) {
                return Err(over_limit("deadline", "max_lifetime_secs", g.limits.max_lifetime_secs, 0, 0));
            }
            vm.deadline_ms = Some(deadline_ms);
            ok(vm.obj(id))
        }
        ("PUT", ["v1", "vms", id, "names"]) => {
            let mut g = f.lock().unwrap();
            let (names, any_name) = want_names(&jb)?;
            let Some(vm) = g.vms.get_mut(*id) else {
                return refuse(StatusCode::NOT_FOUND, "not_found", "no such guest");
            };
            if !vm.running() {
                return Err(conflict(&said, "names", &vm.state));
            }
            vm.names = names;
            vm.any_name = any_name;
            ok(vm.obj(id))
        }
        ("PUT", ["v1", "vms", id, "grants"]) => {
            older_own_grants(f, &jb)?;
            let mut g = f.lock().unwrap();
            if g.fail_grants {
                g.fail_grants = false;
                return refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal", "no");
            }
            if jb.get("revoke").is_some() && g.older_grants {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    "the body: Failed to deserialize the JSON body into the target type: unknown field `revoke`, expected one of `grants`",
                );
            }
            let Some(grants) = jb.get("grants").filter(|v| v.is_object()).cloned() else {
                return refuse(StatusCode::BAD_REQUEST, "bad_request", "grants must be an object");
            };
            let Some(vm) = g.vms.get_mut(*id) else {
                return refuse(StatusCode::NOT_FOUND, "not_found", "no such guest");
            };
            if !vm.running() {
                return Err(conflict(&said, "grants", &vm.state));
            }
            if !vm.cap_enabled {
                return Err(conflict(&said, "grants", "no_capabilities"));
            }
            vm.grants = Some(grants);
            if jb.get("revoke") == Some(&json!(true)) { vm.own = None; }
            ok(vm.obj(id))
        }
        ("PUT", ["v1", "vms", id, "own", "keys"]) => {
            let mut g = f.lock().unwrap();
            if let Own::Refused { r#where, word } = &g.own {
                return Err((StatusCode::BAD_REQUEST, Json(json!({"error": {"code": "own_refused", "where": r#where, "word": word}}))).into_response());
            }
            let Some(vm) = g.vms.get_mut(*id) else { return refuse(StatusCode::NOT_FOUND, "not_found", "no such guest") };
            if !vm.running() { return Err(conflict(&said, "own_keys", &vm.state)); }
            let Some(own) = vm.own.as_mut() else { return refuse(StatusCode::CONFLICT, "no_own", "the guest has no own capabilities") };
            own["keys"] = jb["keys"].clone();
            ok(vm.obj(id))
        }
        ("POST", ["v1", "vms", id, "disk"]) => {
            // As the runner (docs/runner.md, *Sealed guests*): the body's shape, the guest, then
            // what is judged of the body alone (0 is `bad_request`, over `disk_mib_max` `too_big`),
            // for a sealed guest as for any; then a guest not stopped, and a sealed one, are
            // `conflict`; then a shrink is `bad_request`, the same size no change, and the room.
            let mut g = f.lock().unwrap();
            if jb.as_object().is_none_or(|o| o.len() != 1) {
                return refuse(StatusCode::BAD_REQUEST, "bad_request", "the body is {\"new_mib\": n}");
            }
            let new_mib = want_i64(&jb, "new_mib")?;
            let max = g.limits.disk_mib_max;
            let Some(vm) = g.vms.get(*id) else {
                return refuse(StatusCode::NOT_FOUND, "not_found", "no such guest");
            };
            if new_mib <= 0 {
                return refuse(StatusCode::BAD_REQUEST, "bad_request", "new_mib is at least 1");
            }
            if new_mib > max {
                return Err(over_limit("disk", "disk_mib_max", max, 0, 0));
            }
            if vm.state != "stopped" {
                return Err(conflict(&said, "disk", &vm.state));
            }
            if vm.sealed {
                return Err(conflict(&said, "disk", "sealed"));
            }
            if new_mib < vm.disk_mib {
                return refuse(StatusCode::BAD_REQUEST, "bad_request", "a disk only grows");
            }
            if new_mib == vm.disk_mib {
                return ok(vm.obj(id));
            }
            g.check_space("disk", new_mib - vm.disk_mib, new_mib)?;
            let vm = g.vms.get_mut(*id).unwrap();
            vm.disk_mib = new_mib;
            ok(vm.obj(id))
        }
        ("DELETE", ["v1", "vms", id]) => {
            let mut g = f.lock().unwrap();
            if !g.vms.contains_key(*id) {
                return refuse(StatusCode::NOT_FOUND, "not_found", "no such guest");
            }
            let keep_until_ms = match query_i64(&uri, "keep_until_ms") {
                Ok(k) => k,
                Err(r) => return Err(r),
            };
            g.stop_vm(id);
            let vm = g.vms.remove(*id).unwrap();
            // As the runner: the console goes into the pool until the time asked, if it is to come.
            if let Some(until_ms) = keep_until_ms.filter(|&u| u > now_ms()) {
                g.kept.insert(id.to_string(), KeptConsole { bytes: vm.console, cut: vm.console_cut, until_ms });
            }
            // The usage of a guest deleted while it runs is ledgered by the
            // broker before it deletes: the runner's answer is 204 alone.
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        ("GET", ["v1", "vms", id, "network"]) => {
            // HS-59: a running session's counts now (the guest's next names and caps), else the
            // last session's (the fake's names, kept at its end). One whose end is under way is
            // answered once the end is done, or `internal` if it outlasts the wait.
            end_done(f, id).await;
            let g = f.lock().unwrap();
            let Some(vm) = g.vms.get(*id) else {
                return refuse(StatusCode::NOT_FOUND, "not_found", "no such guest");
            };
            if vm.state == "stopping" {
                return refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal", "the guest's session is still ending: its counts come with its end");
            }
            let or_empty = |v: &Value| if v.is_null() { json!({}) } else { v.clone() };
            let body = if vm.state == "running" {
                json!({"live": true, "names": or_empty(&vm.next_names), "caps": or_empty(&vm.next_caps)})
            } else {
                let usage = vm.last_end.as_ref().map(|e| e["usage"].clone()).unwrap_or(Value::Null);
                let mut b = json!({"live": false, "names": or_empty(&usage["names"]), "caps": or_empty(&usage["caps"])});
                if usage["counts_lost"] == json!(true) {
                    b["counts_lost"] = json!(true);
                }
                b
            };
            Ok(Json(body).into_response())
        }
        ("GET", ["v1", "vms", id, "console"]) => {
            let tail = match query_i64(&uri, "tail_bytes") {
                Ok(t) => t,
                Err(r) => return Err(r),
            };
            if tail.is_some_and(|t| t < 0) {
                return refuse(StatusCode::BAD_REQUEST, "bad_request", "tail_bytes is a whole number");
            }
            let g = f.lock().unwrap();
            let (bytes, cut) = if let Some(vm) = g.vms.get(*id) {
                (vm.console.clone(), vm.console_cut)
            } else {
                match g.kept.get(*id).filter(|k| k.until_ms > now_ms()) {
                    Some(k) => (k.bytes.clone(), k.cut),
                    None => return refuse(StatusCode::NOT_FOUND, "not_found", "no such guest, and no console kept of one"),
                }
            };
            let n = tail.map_or(bytes.len(), |t| (t as usize).min(bytes.len()));
            let part = bytes[bytes.len() - n..].to_vec();
            let cut = cut || n < bytes.len();
            let piece = if g.console_piece == 0 { part.len().max(1) } else { g.console_piece };
            let broken = g.console_break;
            drop(g);
            let mut pieces: Vec<Vec<u8>> = part.chunks(piece).map(<[u8]>::to_vec).collect();
            if broken {
                pieces.truncate(1);
            }
            // Each piece its own chunk, a moment apart; a break comes after what went before it
            // was sent (the head with it), as a runner's that dies mid-read.
            let mut items: Vec<Result<Bytes, std::io::Error>> = pieces.into_iter().map(|p| Ok(Bytes::from(p))).collect();
            if broken {
                items.push(Err(std::io::Error::other("broken off")));
            }
            let s = futures_util::stream::iter(items.into_iter().enumerate()).then(|(i, item)| async move {
                if i > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                item
            });
            let mut r = Response::new(axum::body::Body::from_stream(s));
            r.headers_mut().insert("content-type", "application/octet-stream".parse().unwrap());
            r.headers_mut().insert("console-cut", if cut { "true" } else { "false" }.parse().unwrap());
            Ok(r)
        }
        _ => refuse(StatusCode::NOT_FOUND, "not_found", "no such call"),
    }
}

/// Waits for the end under way of a guest that a test put in `stopping`: until the test puts it in
/// another state, or for `Fake::end_wait_ms` where it never does. The real runner's ends are bounded, so its
/// stop finds the guest stopped; a stop here whose wait ran out answers the listed `conflict`.
async fn end_done(f: &FakeRef, id: &str) {
    let until = tokio::time::Instant::now() + std::time::Duration::from_millis(f.lock().unwrap().end_wait_ms);
    while tokio::time::Instant::now() < until && f.lock().unwrap().vms.get(id).is_some_and(|v| v.state == "stopping") {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// A query's whole number, as the runner's queries take one.
fn query_i64(uri: &Uri, name: &str) -> Result<Option<i64>, Response> {
    if let Some(pair) = uri.query().unwrap_or("").split('&').find(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k != name {
            return Err(error(StatusCode::BAD_REQUEST, "bad_request", "an unknown query"));
        }
        return v.parse().map(Some).map_err(|_| error(StatusCode::BAD_REQUEST, "bad_request", "a whole number"));
    }
    Ok(None)
}

/// A copy of a workspace: its files, directories and symlinks, none of its
/// commands.
fn clone_ws(ws: &Workspace) -> Workspace {
    Workspace {
        files: ws.files.clone(),
        dirs: ws.dirs.clone(),
        symlinks: ws.symlinks.clone(),
        cmds: BTreeMap::new(),
        order: vec![],
        daemon: None,
    }
}

/// Boots a guest, or answers why not and leaves it as it was: a create then removes what it made.
/// Waits for the boot as the runner waits for the agent's `ready`. The lock is let go meanwhile.
#[allow(clippy::too_many_arguments)]
async fn boot_or_fail(
    f: &FakeRef,
    id: &str,
    vcpus: i64,
    mem_mib: i64,
    names: Vec<String>,
    any_name: bool,
    deadline_ms: Option<i64>,
    opts: BootOpts,
) -> Result<Response, Response> {
    let ms = {
        let mut g = f.lock().unwrap();
        if g.boot_fail {
            g.boot_fail = false;
            return refuse(StatusCode::BAD_GATEWAY, "boot_failed", "the guest did not come up");
        }
        match g.boot(id, vcpus, mem_mib, names, any_name, deadline_ms, opts) {
            Ok(()) => g.boot_ms,
            Err(r) => return Err(r),
        }
    };
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    let mut g = f.lock().unwrap();
    g.tick();
    ok(g.vms[id].obj(id))
}

/// `POST /v1/vms/{id}/open`: the upgrade (101), then the agent's protocol,
/// relayed to the fake agent on a socketpair as the real runner relays it to
/// the guest's vsock.
///
/// Held (`Fake::holds`) by `open <id>` before the guest is looked at, so the connection is to
/// whichever boot runs when it is let go, and by `opened <id>` once it is made, to the boot that
/// ran then.
async fn open(State(f): State<FakeRef>, Path(id): Path<String>, mut req: Request) -> Response {
    held(&f, &format!("open {id}")).await;
    {
        let mut g = f.lock().unwrap();
        g.tick();
        let request_id = request_id(req.headers());
        g.requests.push(Recorded { method: "POST".into(), path: format!("/v1/vms/{id}/open"), query: String::new(), body: vec![], request_id, upgrade: req.headers().get("upgrade").and_then(|v| v.to_str().ok()).map(str::to_string) });
        if let Some((st, b)) = g.fail_next.take() {
            return (StatusCode::from_u16(st).unwrap(), Json(b)).into_response();
        }
    }
    let upgrade = req
        .headers()
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|u| u.eq_ignore_ascii_case("hostside-agent"))
        && req.headers().get("connection").and_then(|v| v.to_str().ok()).is_some_and(|c| c.to_ascii_lowercase().contains("upgrade"));
    if !upgrade {
        return error(StatusCode::BAD_REQUEST, "bad_request", "open is an upgrade: Connection: upgrade, Upgrade: hostside-agent");
    }
    let (state, said) = { let g = f.lock().unwrap(); (g.vms.get(&id).map(|v| v.state.clone()), g.conflict_reason.clone()) };
    match state.as_deref() {
        None => return error(StatusCode::NOT_FOUND, "not_found", "no such guest"),
        Some("running") => {}
        Some(state) => return conflict(&said, "open", state),
    }
    let on = hyper::upgrade::on(&mut req);
    let (host, agent_side) = std::os::unix::net::UnixStream::pair().unwrap();
    host.set_nonblocking(true).unwrap();
    let mut host = tokio::net::UnixStream::from_std(host).unwrap();
    let f2 = f.clone();
    let id2 = id.clone();
    tokio::spawn(async move {
        // A thread of its own, not the runtime's blocking pool: a test's
        // runtime waits for those at its end, and a wait on a long command
        // would hold it.
        std::thread::spawn(move || agent::session(f2, id2, agent_side));
        match on.await {
            Ok(up) => {
                let mut up = hyper_util::rt::TokioIo::new(up);
                let _ = tokio::io::copy_bidirectional(&mut up, &mut host).await;
            }
            Err(e) => eprintln!("fake runner: upgrade failed: {e}"),
        }
        // The relay's end closes the agent's side.
        drop(host);
    });
    held(&f, &format!("opened {id}")).await;
    (StatusCode::SWITCHING_PROTOCOLS, [("connection", "upgrade"), ("upgrade", "hostside-agent")]).into_response()
}
