//! The protocol: frame types, their JSON bodies, the refusal words.
//!
//! A connection to the agent's port begins with a `ready` frame from the
//! agent, and the host's first frame says what the connection is for: an
//! `exec` runs to the end of the command on that connection alone; an
//! `attach` follows a detached command's output to its end; a `wait` is
//! answered `exit` when the command ends; a `ping`, `files_put`,
//! `files_get`, `cmds`, `cmd_kill`, `cmd_forget` or `halt` is answered and
//! the connection is the host's to close. docs/engine.md has the table; the
//! numbers here are that table's.
//!
//! The codec is [`crate::frame`]. The JSON bodies are here as types, so the
//! agent (which reads the requests and writes the answers) and the broker
//! (which writes the requests, and reads the answers) cannot drift; the
//! agent's own connection type is the agent's, over its vsock, and so are its
//! reads of the guest's `/proc` and `/work`. One body is written from a type
//! of the agent's own: `exit` (and `cmd_list`, which holds it), from the
//! agent's `cmd::Exit`, which is also its exit file on the workspace and is
//! stricter than [`Exit`] here, the broker's reading of it.
//!
//! Nothing a frame carries names the broker's: no sandbox name, no task, no
//! agent (the id of a detached command is the broker's opaque
//! `c-<n>`).

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub use hostside_frame::ty;

/// The refusal words, a closed list. Each is the `code` of an `error`
/// frame; `message` may add the cause, never content.
pub mod code {
    pub const BAD_FRAME: &str = "bad_frame";
    pub const UNKNOWN_FRAME: &str = "unknown_frame";
    pub const BAD_REQUEST: &str = "bad_request";
    pub const NOT_UNDER_WORK: &str = "not_under_work";
    pub const ESCAPE: &str = "escape";
    pub const UNSUPPORTED_ENTRY: &str = "unsupported_entry";
    pub const TOO_LARGE: &str = "too_large";
    pub const NO_SUCH_FILE: &str = "no_such_file";
    pub const NOT_A_FILE: &str = "not_a_file";
    pub const SYMLINK: &str = "symlink";
    pub const IO_ERROR: &str = "io_error";
    pub const DISK_FULL: &str = "disk_full";
    pub const SPAWN: &str = "spawn";
    pub const WORK_UNAVAILABLE: &str = "work_unavailable";
    /// `attach`, `wait`, `cmd_kill` or `cmd_forget` of an id the agent does
    /// not have (a command it pruned, or one of a guest that ended).
    pub const NO_SUCH_COMMAND: &str = "no_such_command";
    /// A ninth detached command while eight run.
    pub const TOO_MANY: &str = "too_many";
    /// A `connect` target disallowed by `H-13` (reserved path, symlink, or port).
    pub const REFUSED: &str = "refused";
}

pub use hostside_frame::VERSION;
/// The most bytes of an `error` frame's message.
pub const MESSAGE_MAX: usize = 256;
/// The workspace, where every file and every command's cwd lives.
pub const WORK: &str = "/work";
/// The sandbox's directory in the workspace (`/v1`'s `cwd`).
pub const SANDBOX: &str = "/work/sandbox";
/// The most detached commands a guest runs at once (the agent's `too_many`).
pub const DETACHED_MAX: usize = 8;

/// A string cut to `max` bytes on a character boundary.
pub fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

// ------------------------------------------------------------------ the agent's answers

#[derive(Serialize, Deserialize, Debug)]
pub struct Ready {
    pub v: u8,
    pub agent: String,
    /// The agent's build, as `image/build.sh` baked it in (`HOSTSIDE_AGENT_BUILD`: the
    /// source's short commit, `+dirty` when the tree was not clean); absent when
    /// the agent was built without it. The runner keeps it as a word and logs it
    /// at the guest's `ready`, so the journal says which image a guest is of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// The workspace as the agent has it: `rw`, `ro` or `none`.
    pub work: String,
    pub boot_ms: u64,
}

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct Pong {
    pub v: u8,
    pub uptime_ms: u64,
    pub work: String,
    /// The workspace's size and free bytes (`statvfs` of `/work`), so the
    /// broker reads a disk's use without a command); `None`
    /// without a workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_free_bytes: Option<u64>,
    /// Orphans the reaper has buried since the boot: processes whose parent
    /// ended before they did.
    pub orphans: u32,
    /// The guest's memory, from `/proc/meminfo` (`MemTotal`, `MemAvailable`),
    /// so the broker reads a guest's use without a command; absent when it
    /// cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_available_bytes: Option<u64>,
    /// The most of the guest's memory its programs and kernel have needed since the boot
    /// (`Halting::mem_peak_bytes`); absent from an agent before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_peak_bytes: Option<u64>,
    /// Whether the boot-launched daemon (`hostside.daemon`) is still alive; absent when none was configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_alive: Option<bool>,
}

/// The agent's answer to `halt`, its last word.
#[derive(Serialize, Deserialize, Debug, Default)]
pub struct Halting {
    /// The most memory the guest needed at once since the boot: `MemTotal` less `MemAvailable`,
    /// so without the page cache it could have dropped, looked at once a second; all of
    /// `MemTotal` once the kernel has killed a process for want of memory. Absent when it was
    /// never read, and from an agent before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_peak_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Error {
    pub code: String,
    pub message: String,
}

/// `ok`: an upload's answer (`files`, `bytes`), `cmd_kill`'s (`running`) or
/// `cmd_forget`'s (`{}`).
#[derive(Serialize, Deserialize, Debug, Default)]
pub struct Ok {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
}

/// `file`: before a file's `data` frames.
#[derive(Serialize, Deserialize, Debug)]
pub struct File {
    pub size: u64,
}

/// The end of a command, the `exit` frame's body: for a plain exec, `code`
/// or `signal` (or `error: spawn` when it ended without a status); for a
/// detached one, the exit file's fields (docs/engine.md, *Detached
/// commands*), with `ended_ms` on the guest's clock.
#[derive(Serialize, Deserialize, Debug, Default)]
pub struct Exit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    /// The same as `exit_code` when it ended by itself (a plain exec's
    /// `code`; a detached one's `code`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost: Option<bool>,
    #[serde(default)]
    pub ended_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capped: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_full: Option<bool>,
    /// The guest's `oom_kill` rose while it ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom: Option<bool>,
}

impl Exit {
    /// The exit as `/v1` reports it: `Some(code)` for an end by exit or by
    /// signal (128 + n), `None` for a spawn failure or a lost command.
    pub fn code(&self) -> Option<i64> {
        self.exit_code.or(self.code)
    }
}

/// `attached`: where the following output starts.
#[derive(Serialize, Deserialize, Debug)]
pub struct Attached {
    pub offset: u64,
    /// The output bytes the command has written so far.
    pub size: u64,
    pub running: bool,
}

/// One command in a `cmd_list`.
#[derive(Serialize, Deserialize, Debug)]
pub struct CmdEntry {
    pub id: String,
    pub running: bool,
    pub pid: Option<u32>,
    pub started_ms: u64,
    /// Output bytes so far.
    pub bytes: u64,
    pub exit: Option<Exit>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct CmdList {
    /// Newest first.
    pub cmds: Vec<CmdEntry>,
}

// ------------------------------------------------------------------ the host's requests

/// `exec`. With `id` and `detach`, the command is the agent's to keep.
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Exec {
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    #[serde(default = "default_cwd")]
    pub cwd: String,
    #[serde(default = "default_uid")]
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub detach: bool,
}

fn default_cwd() -> String {
    WORK.to_string()
}

/// The sandbox user, the image's (`/etc/passwd` in the Dockerfile).
fn default_uid() -> u32 {
    1000
}

/// The id the agent answers to for the boot daemon's output: `attach {id: "daemon"}` reads
/// it as it reads a command's log (HS-58). It is a well-formed id, and **reserved**: no
/// detached command is ever started under it, and the broker's own ids (`c-<n>`) never
/// are it.
pub const DAEMON_ID: &str = "daemon";

/// Whether an id is one the agent takes for a detached command:
/// `^[a-z0-9][a-z0-9-]{0,63}$`, one component of a name with nothing of a
/// path in it (the agent names the command's directory by it).
pub fn id_is_well_formed(id: &str) -> bool {
    let b = id.as_bytes();
    let first = b.first().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    first
        && b.len() <= 64
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `kill` (a plain exec) and `cmd_kill` (a detached one): `signal` is a
/// name (`SIGTERM`), `SIGKILL` when absent.
#[derive(Serialize, Deserialize, Debug, Default)]
pub struct Signal {
    #[serde(default)]
    pub signal: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct FilesPut {
    pub path: String,
    #[serde(default)]
    pub format: Format,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Debug)]
pub enum Format {
    #[default]
    #[serde(rename = "tar")]
    Tar,
    #[serde(rename = "tar.gz")]
    TarGz,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct FilesGet {
    pub path: String,
}

/// `attach`: from `offset`, or the last `tail` bytes (one of the two).
#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Eq)]
pub struct Attach {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct CmdKill {
    pub id: String,
    #[serde(default)]
    pub signal: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct CmdForget {
    pub id: String,
}

/// `wait {id}`: answered by `exit` when the command ends.
#[derive(Serialize, Deserialize, Debug)]
pub struct Wait {
    pub id: String,
}

/// `connect`: open a bidirectional stream to a guest Unix socket or loopback TCP port.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Connect {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_port: Option<u16>,
}

/// Parses a JSON body of a frame already read.
pub fn parse<T: DeserializeOwned>(payload: &[u8]) -> Option<T> {
    serde_json::from_slice(payload).ok()
}

/// A frame's body as JSON, written the way the agent reads it.
pub fn body<T: Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_type_has_a_name() {
        for t in [ty::READY, ty::PONG, ty::EXEC, ty::STARTED, ty::STDOUT, ty::STDERR, ty::STDIN,
                  ty::STDIN_EOF, ty::EXIT, ty::KILL, ty::ATTACH, ty::ATTACHED, ty::CMDS, ty::CMD_LIST,
                  ty::CMD_KILL, ty::CMD_FORGET, ty::WAIT, ty::PING, ty::FILES_PUT, ty::FILES_GET, ty::FILE,
                  ty::HALT, ty::HALTING, ty::OK, ty::CONNECT, ty::DATA, ty::END, ty::ERROR] {
            assert_ne!(ty::name(t), "unknown");
        }
        assert_eq!(ty::CONNECT, 0x28);
        assert_eq!(ty::name(ty::CONNECT), "connect");
        assert_eq!(ty::name(0x7f), "unknown");
        assert_eq!(ty::name(0x1f), "unknown");
        assert_eq!(
            (ty::ATTACH, ty::ATTACHED, ty::CMDS, ty::CMD_LIST, ty::CMD_KILL, ty::CMD_FORGET, ty::WAIT),
            (0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e)
        );
    }

    #[test]
    fn the_error_body() {
        let e = Error { code: code::ESCAPE.into(), message: "3 entries".into() };
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"code":"escape","message":"3 entries"}"#
        );
        let e: Error = serde_json::from_str(r#"{"code":"no_such_command","message":"gone"}"#).unwrap();
        assert_eq!(e.code, code::NO_SUCH_COMMAND);
    }

    #[test]
    fn the_ready_and_pong_bodies() {
        let r = Ready { v: VERSION, agent: "hostside-agent".into(), build: Some("a1b2c3d+dirty".into()), work: "rw".into(), boot_ms: 12 };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            format!(r#"{{"v":{VERSION},"agent":"hostside-agent","build":"a1b2c3d+dirty","work":"rw","boot_ms":12}}"#)
        );
        // An agent built without a stamp says nothing of one; a `ready` of the first
        // protocol (no stamp, `v` 1) still reads, so the hosts can name its version.
        let r = Ready { v: VERSION, agent: "hostside-agent".into(), build: None, work: "rw".into(), boot_ms: 12 };
        assert_eq!(serde_json::to_string(&r).unwrap(), format!(r#"{{"v":{VERSION},"agent":"hostside-agent","work":"rw","boot_ms":12}}"#));
        let r: Ready = serde_json::from_str(r#"{"v":1,"agent":"hostside-agent","work":"rw","boot_ms":12}"#).unwrap();
        assert_eq!((r.v, r.build.as_deref()), (1, None));
        let pong = Pong {
            v: VERSION,
            uptime_ms: 104,
            work: "rw".into(),
            work_size_bytes: Some(1020702720),
            work_free_bytes: Some(950185984),
            orphans: 0,
            mem_total_bytes: Some(1023723520),
            mem_available_bytes: Some(812851200),
            mem_peak_bytes: Some(734003200),
            daemon_alive: None,
        };
        assert_eq!(
            serde_json::to_string(&pong).unwrap(),
            format!(r#"{{"v":{VERSION},"uptime_ms":104,"work":"rw","work_size_bytes":1020702720,"work_free_bytes":950185984,"orphans":0,"mem_total_bytes":1023723520,"mem_available_bytes":812851200,"mem_peak_bytes":734003200}}"#)
        );
        // An agent from before the peak answers `halt` with an empty body.
        assert_eq!(serde_json::from_str::<Halting>("{}").unwrap().mem_peak_bytes, None);
        assert_eq!(serde_json::to_string(&Halting { mem_peak_bytes: None }).unwrap(), "{}");
        assert_eq!(serde_json::to_string(&Halting { mem_peak_bytes: Some(5) }).unwrap(), r#"{"mem_peak_bytes":5}"#);
        // Connect rejects unknown fields (F-22).
        assert!(serde_json::from_str::<Connect>(r#"{"unix":"/run/x","extra":1}"#).is_err());
        // Without a workspace or a readable meminfo, the fields are absent.
        let pong = Pong { v: VERSION, uptime_ms: 1, work: "none".into(), ..Pong::default() };
        assert_eq!(serde_json::to_string(&pong).unwrap(), format!(r#"{{"v":{VERSION},"uptime_ms":1,"work":"none","orphans":0}}"#));
        // The agent's own answer, of the first protocol and of this one, reads.
        let p: Pong = serde_json::from_str(r#"{"v":1,"uptime_ms":1,"work":"none","orphans":0}"#).unwrap();
        assert_eq!((p.v, p.work.as_str(), p.mem_available_bytes), (1, "none", None));
    }

    #[test]
    fn the_exit_forms() {
        let e: Exit = serde_json::from_str(r#"{"code":3}"#).unwrap();
        assert_eq!(e.code(), Some(3));
        let e: Exit = serde_json::from_str(r#"{"signal":"SIGKILL"}"#).unwrap();
        assert_eq!((e.code(), e.signal.as_deref()), (None, Some("SIGKILL")));
        let e: Exit = serde_json::from_str(
            r#"{"exit_code":137,"signal":"SIGKILL","ended_ms":1000,"capped":true,"oom":true}"#,
        )
        .unwrap();
        assert_eq!((e.code(), e.capped, e.oom, e.ended_ms), (Some(137), Some(true), Some(true), 1000));
        let e: Exit = serde_json::from_str(r#"{"exit_code":null,"lost":true,"ended_ms":9}"#).unwrap();
        assert_eq!((e.code(), e.lost), (None, Some(true)));
        let e: Exit = serde_json::from_str(r#"{"error":"spawn","message":"fork: again","ended_ms":1}"#).unwrap();
        assert_eq!((e.code(), e.error.as_deref()), (None, Some("spawn")));
    }

    #[test]
    fn the_requests() {
        let e = Exec { argv: vec!["git".into(), "clone".into()], env: Default::default(), cwd: WORK.into(), uid: 1000, id: Some("c-1".into()), detach: true };
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({"argv":["git","clone"],"env":{},"cwd":"/work","uid":1000,"id":"c-1","detach":true})
        );
        let e: Exec = serde_json::from_str(r#"{"argv":["ls"]}"#).unwrap();
        assert_eq!((e.cwd.as_str(), e.uid, e.detach, e.id), ("/work", 1000, false, None));
        let a = Attach { id: "c-2".into(), offset: None, tail: Some(4096) };
        assert_eq!(serde_json::to_string(&a).unwrap(), r#"{"id":"c-2","tail":4096}"#);
        let a: Attach = serde_json::from_str(r#"{"id":"c-2","offset":0}"#).unwrap();
        assert_eq!(a.offset, Some(0));
        let p = FilesPut { path: SANDBOX.into(), format: Format::TarGz, size: Some(12) };
        assert_eq!(serde_json::to_string(&p).unwrap(), r#"{"path":"/work/sandbox","format":"tar.gz","size":12}"#);
        let k = CmdKill { id: "c-3".into(), signal: String::new() };
        assert_eq!(serde_json::to_string(&k).unwrap(), r#"{"id":"c-3","signal":""}"#);
        let w = Wait { id: "c-3".into() };
        assert_eq!(body(&w), br#"{"id":"c-3"}"#);
        let c = Connect { unix: Some("/run/bot/rpc.sock".into()), tcp_port: None };
        assert_eq!(serde_json::to_string(&c).unwrap(), r#"{"unix":"/run/bot/rpc.sock"}"#);
        let c: Connect = serde_json::from_str(r#"{"tcp_port":8080}"#).unwrap();
        assert_eq!(c, Connect { unix: None, tcp_port: Some(8080) });
    }

    #[test]
    fn the_answer_bodies() {
        let a = Attached { offset: 5, size: 10, running: true };
        assert_eq!(serde_json::to_string(&a).unwrap(), r#"{"offset":5,"size":10,"running":true}"#);
        let l = CmdList {
            cmds: vec![CmdEntry {
                id: "b2".into(),
                running: true,
                pid: Some(42),
                started_ms: 20,
                bytes: 6,
                exit: None,
            }],
        };
        assert_eq!(
            serde_json::to_string(&l).unwrap(),
            r#"{"cmds":[{"id":"b2","running":true,"pid":42,"started_ms":20,"bytes":6,"exit":null}]}"#
        );
        let l: CmdList = serde_json::from_str(r#"{"cmds":[{"id":"b1","running":false,"pid":null,"started_ms":10,"bytes":0,"exit":{"exit_code":null,"lost":true,"ended_ms":9}}]}"#).unwrap();
        assert_eq!(l.cmds[0].exit.as_ref().unwrap().lost, Some(true));
        let o: Ok = serde_json::from_str(r#"{"running":false}"#).unwrap();
        assert_eq!(o.running, Some(false));
        let o: Ok = serde_json::from_str(r#"{"files":2,"bytes":9}"#).unwrap();
        assert_eq!((o.files, o.bytes, o.running), (Some(2), Some(9), None));
        let o: Ok = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!((o.files, o.bytes), (None, None));
    }

    #[test]
    fn ids_of_detached_commands() {
        for ok in ["c-1", "a", "7", "z9", "build-1", "cmd-fake0002", "c-999999", "c-abcdefghijklmnopqrstuvwxyz-0123456789", &"a".repeat(64)] {
            assert!(id_is_well_formed(ok), "{ok}");
        }
        for bad in ["", "-1", "-a", "A", "C-1", "c_1", "a.b", "a/b", "..", "a b", "a\0", "c-1\n", "é", &"a".repeat(65), &format!("c-{}", "x".repeat(64))] {
            assert!(!id_is_well_formed(bad), "{bad:?}");
        }
    }

    #[test]
    fn cut_keeps_a_character_whole() {
        assert_eq!(cut("é".into(), 1), "");
        assert_eq!(cut("aé".into(), 2), "a");
        assert_eq!(cut("abc".into(), 10), "abc");
    }
}
