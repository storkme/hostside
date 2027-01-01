#![allow(clippy::result_large_err)] // the same `Failed` the library carries; see crates/cli/src/lib.rs

//! hostside: a command-line client for hostsided's `/v1` API
//! (SPEC.md), on the caller's own Unix socket. docs/cli.md says how to use it.

mod args;
mod bundle;
mod dial;
mod drain;
mod forward;
mod built;
mod made;
mod manifest;
mod own;
mod progress;
mod schema;
mod shell;
mod show;
mod supply;
mod style;
mod term;

use hostside_client::{api, cp, ndjson, units};
use hostside_client::units::SessionTimeout;

use api::{fields, pct, sb, Client, Error};
use args::{Cmd, CompletionShell, EnvSave, GitFetch, GitPush, GrantSel, Global, Loc, New, Run, Source};
use hyper::Method;
use ndjson::{Line, EXIT_FAILED};
use serde_json::{json, Map, Value};
use std::ffi::OsString;
use std::future::Future;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

/// Exit statuses of this program's own (a usage error's 2 is clap's).
pub(crate) const EXIT_REFUSED: i32 = 1;

/// Where the broker is: --sock, else $HOSTSIDE_SOCK, else the conventional
/// path for this user if it is there (on a Mac, the one in the home directory). Resolved once for the command, links resolved (item 11):
/// every connection and every approval's host is this one path, so a link changed in between
/// changes neither.
fn socket(g: &Global) -> Result<PathBuf, String> {
    g.resolved_sock
        .get_or_init(|| {
            let p = resolve_socket(g)?;
            // A broker on another host (ssh.rs): its address is the one name for it.
            if let Some(a) = p.to_str().and_then(hostside_client::ssh::Address::parse) {
                return a.map(|a| PathBuf::from(a.to_string()));
            }
            Ok(std::fs::canonicalize(&p).unwrap_or(p))
        })
        .clone()
}

/// The broker socket as `--sock`, `HOSTSIDE_SOCK` or the conventional path gives it.
fn resolve_socket(g: &Global) -> Result<PathBuf, String> {
    if let Some(s) = &g.sock {
        return Ok(PathBuf::from(s));
    }
    if let Some(s) = std::env::var_os("HOSTSIDE_SOCK").filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(s));
    }
    if cfg!(target_os = "macos") {
        let home = std::env::var_os("HOME").filter(|h| !h.is_empty());
        return home_socket(home.as_deref().map(std::path::Path::new), rustix::process::geteuid().as_raw());
    }
    let user = std::env::var("USER").ok().filter(|u| !u.is_empty()).or_else(login_name);
    pick_socket(user.as_deref(), |p| p.exists())
}

/// A Mac's conventional socket, `~/.hostside/api.sock`: a forward's, from a host or a virtual
/// machine. There is one when anything has that name, a dead forward's socket and a link to a
/// socket that is gone included: connecting then says what is wrong with it. Whoever answers on
/// it is believed, so the directory, the entry and what a link leads to must be `uid`'s own, and
/// the directory's mode must keep others from writing in it. These say early and clearly what is wrong; what a path
/// check cannot see (a link changed since, an ACL) the check of the listener does ([`client`]).
fn home_socket(home: Option<&std::path::Path>, uid: u32) -> Result<PathBuf, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Some(home) = home else {
        return Err("no broker socket: pass --sock PATH or set HOSTSIDE_SOCK (HOME is not set)".into());
    };
    let dir = home.join(".hostside");
    let sock = dir.join("api.sock");
    let entry = match std::fs::symlink_metadata(&sock) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("no broker socket: pass --sock PATH or set HOSTSIDE_SOCK ({} is not there)", sock.display()));
        }
        Err(e) => return Err(format!("cannot look at {}: {e} (pass --sock PATH or set HOSTSIDE_SOCK)", sock.display())),
    };
    let parent = std::fs::metadata(&dir).map_err(|e| format!("cannot look at {}: {e}", dir.display()))?;
    let target = match std::fs::metadata(&sock) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None, // a link to nothing
        Err(e) => return Err(format!("cannot look at what {} leads to: {e} (pass --sock PATH or set HOSTSIDE_SOCK)", sock.display())),
    };
    for (what, owner) in [(&dir, Some(parent.uid())), (&sock, Some(entry.uid())), (&sock, target.map(|m| m.uid()))] {
        if let Some(owner) = owner.filter(|o| *o != uid) {
            return Err(format!("{} belongs to another user (uid {owner}): not used; pass --sock PATH or set HOSTSIDE_SOCK to use a socket all the same", what.display()));
        }
    }
    // In a directory others may write, the socket could be another's by the time it is connected to.
    if parent.permissions().mode() & 0o022 != 0 {
        return Err(format!("others may write in {0}: not used; chmod 700 {0}, or pass --sock PATH or set HOSTSIDE_SOCK", dir.display()));
    }
    Ok(sock)
}

/// The client for the command's socket. On a Mac's conventional one, the listener must be the user's own or root's.
fn client(g: &Global) -> Result<Client, String> {
    let c = Client::new(socket(g)?);
    let named = g.sock.is_some() || std::env::var_os("HOSTSIDE_SOCK").is_some_and(|s| !s.is_empty());
    Ok(if cfg!(target_os = "macos") && !named { c.only_listener(rustix::process::geteuid().as_raw()) } else { c })
}

/// The host a build's approval is for (item 11): the one socket path the build connects to.
fn approval_host(g: &Global) -> Option<PathBuf> {
    socket(g).ok()
}

/// The conventional socket of `user`: `/run/hostside/<user>/api.sock`, if it is there.
fn pick_socket(user: Option<&str>, exists: impl Fn(&std::path::Path) -> bool) -> Result<PathBuf, String> {
    let Some(u) = user else {
        return Err("no broker socket: pass --sock PATH or set HOSTSIDE_SOCK".into());
    };
    let path = PathBuf::from(format!("/run/hostside/{u}/api.sock"));
    if exists(&path) {
        Ok(path)
    } else {
        Err(format!("no broker socket: pass --sock PATH or set HOSTSIDE_SOCK ({} is not there)", path.display()))
    }
}

fn login_name() -> Option<String> {
    let pw = unsafe { libc::getpwuid(libc::getuid()) };
    if pw.is_null() {
        return None;
    }
    let name = unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) };
    Some(name.to_string_lossy().into_owned())
}

fn out(text: &str) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(text.as_bytes());
    let _ = o.flush();
}

/// The broker's bytes as they came, with a newline.
fn raw(bytes: &[u8]) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(bytes);
    if !bytes.ends_with(b"\n") {
        let _ = o.write_all(b"\n");
    }
    let _ = o.flush();
}

/// Exit status after a Ctrl-C (128 + SIGINT), as a shell's.
pub(crate) const EXIT_INTERRUPTED: i32 = 130;

/// The response header naming the command a `POST …/commands` call started.
const COMMAND_ID_HEADER: &str = "broker-command-id";
use hostside_client::WAITING_FOR_ROOM;

/// Said when a create's answer never came ([`Error::may_have_been_done`]), before the reason.
const CREATE_UNANSWERED: &str = "hostside: the create was not answered; a sandbox may have been made (check with hostside ls)";

/// The same of a resume.
fn say_resume_unanswered(name: &str) {
    let shown = hostside_client::display::escape_display(name);
    say(&format!("hostside: the resume was not answered; {shown} may have started (check with hostside show {shown})"));
}

/// Await a create or resume. The timer is Tokio's monotonic clock, rather than a wall-clock
/// timestamp which can step while the broker waits.
async fn wait_for_room<T>(wait_ms: Option<u64>, notice: impl FnOnce(), call: impl Future<Output = T>) -> T {
    let Some(_) = wait_ms else {
        return call.await;
    };
    tokio::pin!(call);
    tokio::select! {
        r = &mut call => r,
        _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
            notice();
            call.await
        }
    }
}

fn command_id(headers: &hyper::HeaderMap) -> Option<String> {
    headers
        .get(COMMAND_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// An attached run: its output as it comes, and its exit status. Ctrl-C stops the command in
/// the sandbox too, as ssh does, rather than leave it to run on: the id comes from the
/// response's `Broker-Command-Id` header when present, else from the one command whose start
/// the broker recorded while this run's request was on its way ([`own_command`]), and it is
/// sent SIGTERM. One line says what was done, and hostside exits 130. A second Ctrl-C
/// meanwhile, or a kill that fails, just exits.
///
/// `end.failed` is set when the stream ended with the command's own non-zero exit (not a timeout, an
/// interrupt, a command that did not start, or hostside's own failure).
async fn run_attached(c: &Client, name: &str, body: &Value, json_out: bool, end: &mut RunEnd) -> Result<i32, Error> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut int = signal(SignalKind::interrupt()).map_err(|e| Error::other(format!("signals: {e}")))?;
    let again = |name: &str| format!("interrupted again; the command may still run: hostside cmds {name}");
    let sent = units::now_ms();
    let sent_at = std::time::Instant::now();
    let path = sb(name, "/commands");
    let open = c.open(Method::POST, &path, Some(body));
    tokio::pin!(open);
    // The answer's head comes once the command has started (or been refused). A Ctrl-C before
    // it does not drop the request: the command may be starting, so its answer is waited for
    // (bounded), and only then is the command looked for.
    let (resp, interrupted) = tokio::select! {
        biased;
        r = &mut open => (r?, false),
        _ = int.recv() => {
            let r = tokio::select! {
                biased;
                r = tokio::time::timeout(std::time::Duration::from_secs(30), &mut open) => r,
                _ = int.recv() => return interrupted_line(again(name)),
            };
            match r {
                Ok(Ok(resp)) => (resp, true),
                // A refusal, or no connection at all: it did not start. Anything else came after
                // the request went out, so it may have.
                Ok(Err(e @ (Error::Broker { .. } | Error::Connect { .. }))) => {
                    return interrupted_line(format!("interrupted; the command did not start ({e})"))
                }
                Ok(Err(e)) => return interrupted_line(format!("interrupted; the command may have started ({e}): hostside cmds {name}")),
                Err(_) => {
                    return interrupted_line(format!("interrupted; no answer from the broker in 30 s, so the command may yet start: hostside cmds {name}"))
                }
            }
        }
    };
    let answered_wall = units::now_ms();
    let answered_at = std::time::Instant::now();
    let window = command_window(sent, sent_at, answered_wall, answered_at);
    let cmd_id = command_id(resp.headers());
    if !interrupted {
        // The stream's end comes first when both are ready, so a finished command's status is
        // never lost to a Ctrl-C at the same moment.
        let ended = tokio::select! {
            biased;
            code = stream_out_ended(c, resp, json_out, end) => Some(code),
            _ = int.recv() => None,
        };
        if let Some(code) = ended {
            if end.cut_there && !json_out {
                let ran_out = tokio::select! {
                    w = c.time_ran_out(name) => w,
                    _ = int.recv() => None,
                };
                if let Some(why) = ran_out {
                    eprintln!("  {why}");
                }
            }
            if let (true, Some(id)) = (end.broke, &cmd_id) {
                let id = hostside_frame::escape_terminal(id);
                eprintln!("  the command may still run there; its output, from the start: hostside logs {name} {id}");
            }
            return Ok(code);
        }
    } else {
        drop(resp);
    }
    // The stream is closed now: a command that runs as a plain exec (SPEC.md, *Commands*) ends
    // with it; any other is stopped here.
    let line = tokio::select! {
        biased;
        l = stop_own(c, name, cmd_id.as_deref(), window) => l,
        _ = int.recv() => again(name),
    };
    interrupted_line(line)
}

fn interrupted_line(line: String) -> Result<i32, Error> {
    let _ = std::io::stdout().flush();
    eprintln!("\nhostside: {line}");
    Ok(EXIT_INTERRUPTED)
}

/// Stops this run's command (taking its id from `Broker-Command-Id` when the broker sent it,
/// else finding it by its start time), sends it SIGTERM and waits a little for its end. What
/// was done, as one line. (The kill answers 204 also when the guest has no such command left,
/// so its end is read back rather than taken from the 204.)
async fn stop_own(c: &Client, name: &str, cmd_id: Option<&str>, window: Option<(i64, i64)>) -> String {
    let hint = format!("hostside cmds {name}");
    let bound = std::time::Duration::from_secs(10);
    let id = match cmd_id {
        // The kill answers 204 for a command that has ended too, so its status is read first:
        // a Ctrl-C can race the command's own end, or come while a command that never started
        // is being answered.
        Some(id) => {
            let one = sb(name, &format!("/commands/{}", pct(id, false)));
            match tokio::time::timeout(bound, c.json(Method::GET, &one, None)).await {
                Ok(Ok((v, _))) if v.get("status").and_then(Value::as_str).is_some_and(|s| s != "running") => {
                    return format!("interrupted; {} had already ended", hostside_frame::escape_terminal(id))
                }
                _ => id.to_string(),
            }
        }
        None => {
            let Some((from_ms, to_ms)) = window else {
                return format!("interrupted; the clock moved while the command was starting, so none was stopped: {hint}");
            };
            let list = match tokio::time::timeout(bound, c.json(Method::GET, &sb(name, "/commands"), None)).await {
                Ok(Ok((v, _))) => v,
                Ok(Err(e)) => return format!("interrupted; the command may still run (the list of commands: {e}): {hint}"),
                Err(_) => return format!("interrupted; the command may still run (no answer for the list of commands): {hint}"),
            };
            if clock_before_window_end(to_ms, units::now_ms()) {
                return format!("interrupted; the clock moved, so none was stopped: {hint}");
            }
            match own_command(&list, from_ms, to_ms) {
                Own::Running(id) => id,
                Own::Ended(id) => return format!("interrupted; {} had already ended", hostside_frame::escape_terminal(&id)),
                Own::NotFound => return format!("interrupted; this run's command was not found, so none was stopped: {hint}"),
                Own::Many(n) => return format!("interrupted; {n} commands started at that moment, so none was stopped: {hint}"),
            }
        }
    };
    let one = sb(name, &format!("/commands/{}", pct(&id, false)));
    let (kill, sig) = (format!("{one}/kill"), json!({"signal": 15}));
    let id = hostside_frame::escape_terminal(&id);
    match tokio::time::timeout(bound, c.call(Method::POST, &kill, Some(&sig))).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return format!("interrupted; could not stop {id} ({e}): {hint}"),
        Err(_) => return format!("interrupted; no answer to the kill of {id}: {hint}"),
    }
    let after = tokio::time::timeout(bound, c.json(Method::GET, &format!("{one}?wait=3"), None)).await;
    match after {
        Ok(Ok((v, _))) if v.get("status").and_then(Value::as_str) != Some("running") => {
            format!("interrupted; sent SIGTERM to {id} in {name}, and it ended")
        }
        Ok(Ok(_)) => format!("interrupted; sent SIGTERM to {id} in {name}, and it still runs: hostside kill {name} {id} --signal KILL"),
        _ => format!("interrupted; sent SIGTERM to {id} in {name}; whether it ended is not known: {hint}"),
    }
}

const ROOM_MS: i64 = 5;

/// Adjacent wall and monotonic readings at send and at the answer head define a wall-ms
/// window for the broker's start stamp. Return None when elapsed readings disagree by more
/// than ROOM_MS (HS-247); the caller then stops nothing. The end uses sent plus monotonic
/// elapsed so a wall-clock step cannot invert it (HS-42); room covers millisecond rounding.
/// Only net displacement is detected, so opposite steps can cancel. A false detection only
/// causes a refusal.
fn command_window(sent: i64, sent_at: std::time::Instant, answered: i64, answered_at: std::time::Instant) -> Option<(i64, i64)> {
    let elapsed = answered_at.duration_since(sent_at).as_millis() as i64;
    if (i128::from(answered) - i128::from(sent) - i128::from(elapsed)).abs() > i128::from(ROOM_MS) {
        None
    } else {
        Some((sent, sent + elapsed))
    }
}

/// Whether the wall clock has fallen behind the end of the startup window.
/// A backward step after the answer head can pull a later command’s stamp into the window.
fn clock_before_window_end(end_ms: i64, now_ms: i64) -> bool {
    now_ms < end_ms
}

/// What a `GET …/commands` list says of this run's command.
#[derive(Debug, PartialEq)]
enum Own {
    Running(String),
    Ended(String),
    NotFound,
    Many(usize),
}

/// This run's command: the one command in the list, whatever its status, whose `started_at`
/// lies between `from_ms` and `to_ms`. The broker records `started_at` after the request
/// arrives and before it answers, by the same clock as this one (its socket is on this host),
/// so the room is only for rounding to the millisecond. With none, or more than one (another
/// command started in the same moment, even one that has ended since), there is no guess.
fn own_command(list: &Value, from_ms: i64, to_ms: i64) -> Own {
    let found: Vec<&Value> = list
        .get("commands")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|c| {
            c.get("started_at")
                .and_then(Value::as_str)
                .and_then(units::parse_time_ms)
                .is_some_and(|t| t >= from_ms - ROOM_MS && t <= to_ms + ROOM_MS)
        })
        .collect();
    match found.as_slice() {
        [one] => {
            let id = one.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            if id.is_empty() {
                Own::NotFound
            } else if one.get("status").and_then(Value::as_str) == Some("running") {
                Own::Running(id)
            } else {
                Own::Ended(id)
            }
        }
        [] => Own::NotFound,
        many => Own::Many(many.len()),
    }
}

/// One profile is sent as `profile`, two or more as `profiles` in the order given; none is
/// nothing. Their count, duplicates and which may stand alone are the broker's to refuse.
fn profile_key(profiles: &[String]) -> Option<(&'static str, Value)> {
    match profiles {
        [] => None,
        [one] => Some(("profile", json!(one))),
        many => Some(("profiles", json!(many))),
    }
}

/// The body of a profile change: the profiles as for a create, and `allow` when hosts are given.
/// With `--allow` alone it is `{"allow": [...]}`.
fn profile_body(profiles: &[String], allow: &[String]) -> Value {
    let mut body = json!({});
    if let Some((k, v)) = profile_key(profiles) {
        body[k] = v;
    }
    if !allow.is_empty() {
        body["allow"] = json!(allow);
    }
    body
}

/// How many connections the sandbox's session has had refused, as `hostside network` counts them
/// (every name's refusals, `(others)` too), or `None` when the read does not answer in 2 s or
/// fails: the hint that uses it is then left out.
async fn refused_connections(c: &Client, name: &str) -> Option<u64> {
    let path = sb(name, "/network");
    let read = c.json(Method::GET, &path, None);
    let (v, _) = tokio::time::timeout(std::time::Duration::from_secs(2), read).await.ok()?.ok()?;
    let names = v.get("names")?.as_object()?;
    Some(names.values().filter_map(|n| n.get("refused")?.as_object()).flat_map(|r| r.values()).filter_map(Value::as_u64).sum())
}

/// The id of the newest command in a `GET …/commands` answer (newest first), the one
/// `hostside cmds` lists first.
fn newest_command(v: &Value) -> Option<String> {
    Some(v.get("commands")?.as_array()?.first()?.get("id")?.as_str()?.to_string())
}

/// What `run --detach` says on stderr after the command's id.
fn detached_hint(name: &str, id: &str) -> String {
    let id = hostside_frame::escape_terminal(id);
    format!("hostside: {id} runs detached; follow it with: hostside logs {name} {id}")
}

/// A line on stderr that may fail to be written (a closed or broken pipe) without anything else
/// failing: for what is said after a side effect has already succeeded. (`eprintln!` panics on a
/// broken pipe, which would turn a done `rm` into a panic status.)
fn say(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// The answer of `GET /v1/notices` with only the rows of sandbox `name`, any other top-level key
/// as it came.
fn only_sandbox(v: &Value, name: &str) -> Value {
    let mut v = v.clone();
    if let Some(list) = v.get_mut("notices").and_then(Value::as_array_mut) {
        list.retain(|n| n.get("sandbox").and_then(Value::as_str) == Some(name));
    }
    v
}

/// `notices --box NAME`: the broker's list with the rows of `name` alone. With `--wait`, it asks
/// again until a row of `name` is there or the time is out: the broker's wait returns at once
/// while any notice is held, those of other sandboxes too, so a filter cannot hand its wait on.
/// While the broker holds no notice at all it is asked to wait, for what is left of the time;
/// while it holds some, once a second.
async fn notices_of(c: &Client, name: &str, wait_ms: Option<u64>) -> Result<Value, Error> {
    use std::time::{Duration, Instant};
    let end = wait_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
    let empty = |v: &Value| v.get("notices").and_then(Value::as_array).is_none_or(|a| a.is_empty());
    let mut last = json!({"notices": []});
    loop {
        // Every request is bounded by the time left, and none starts at or past the end.
        let left = end.map(|e| e.saturating_duration_since(Instant::now()));
        let path = match left {
            Some(l) if l.is_zero() => return Ok(last),
            Some(l) => format!("/v1/notices?wait={}", l.as_millis().div_ceil(1000).min(120)),
            None => "/v1/notices".to_string(),
        };
        let call = c.json(Method::GET, &path, None);
        let (v, _) = match left {
            Some(l) => match tokio::time::timeout(l, call).await {
                Ok(r) => r?,
                Err(_) => return Ok(last),
            },
            None => call.await?,
        };
        let mine = only_sandbox(&v, name);
        if end.is_none() || !empty(&mine) {
            return Ok(mine);
        }
        last = mine;
        // Others' notices are held, so the broker answered at once: do not ask in a loop.
        if !empty(&v) {
            let left = end.map_or(Duration::ZERO, |e| e.saturating_duration_since(Instant::now()));
            tokio::time::sleep(Duration::from_secs(1).min(left)).await;
        }
    }
}

/// The host names of its own that a sandbox's profile change would take away, and its named
/// network grants. `allow` on the object is every grant's, so where the object has `network` the
/// hosts are `default`'s.
fn own_and_grants(v: &Value) -> (Vec<String>, Vec<String>) {
    match v.get("network").and_then(Value::as_object) {
        Some(n) => (strings(n.get("default").and_then(|d| d.get("allow"))), n.keys().filter(|k| *k != "default").cloned().collect()),
        None => (strings(v.get("allow")), Vec::new()),
    }
}

/// A create's body: only what was given. Whatever is left out (sizes, the session's time, the
/// profile, the grants) is the broker's to decide, from its config for this client.
fn create_body(n: &New) -> Value {
    let mut body = json!({});
    if let Some(name) = &n.name {
        body["name"] = json!(name);
    }
    if let Some(t) = &n.task {
        body["task"] = json!(t);
    }
    if let Some(p) = profile_key(&n.profiles) {
        body[p.0] = p.1;
    }
    if !n.allow.is_empty() {
        body["allow"] = json!(n.allow);
    }
    if let Some(expiry) = n.keep {
        body["persistent"] = json!(true);
        if expiry > 0 {
            body["snapshot_expiry_ms"] = json!(expiry);
        }
    } else if n.no_keep {
        body["persistent"] = json!(false);
    }
    for (k, v) in [
        ("vcpus", n.vcpus),
        (fields::MEM, n.mem_mib),
        (fields::DISK, n.disk_mib),
        ("wait_ms", n.wait_ms),
    ] {
        if let Some(v) = v {
            body[k] = json!(v);
        }
    }
    if let Some(t) = n.timeout_ms {
        body["timeout_ms"] = Value::from(t);
    }
    if n.killed_first {
        body["killed_first"] = json!(true);
    }
    if let Some(sel) = &n.grants {
        grants_into(&mut body, sel);
    }
    if !n.env.is_empty() {
        body["env"] = env_map(&n.env);
    }
    match &n.source {
        Some(Source::Git { url, revision, depth }) => {
            let mut git = json!({"url": url});
            if let Some(r) = revision {
                git["revision"] = json!(r);
            }
            if let Some(d) = depth {
                git["depth"] = json!(d);
            }
            body["source"] = json!({"git": git});
        }
        Some(Source::From(b)) => body["source"] = json!({"from": b}),
        Some(Source::Environment(e)) => body["source"] = json!({"environment": e}),
        None => {}
    }
    body
}

/// `PUT /v1/environments/NAME`'s body: the source sandbox, and as `sandbox` only the defaults
/// that were given (`--mem` is `mem_mib`, `--keep DURATION` is `snapshot_expiry_ms`). No `sandbox` key
/// at all when none was.
fn environment_body(e: &EnvSave) -> Value {
    let mut defaults = json!({});
    if let Some(p) = profile_key(&e.profiles) {
        defaults[p.0] = p.1;
    }
    if !e.allow.is_empty() {
        defaults[hostside_client::recipe::ALLOW_KEY] = json!(e.allow);
    }
    if e.no_keep {
        defaults["persistent"] = json!(false);
    }
    if let Some(expiry) = e.keep {
        defaults["persistent"] = json!(true);
        if expiry > 0 {
            defaults["snapshot_expiry_ms"] = json!(expiry);
        }
    }
    for (k, v) in [("vcpus", e.vcpus), ("mem_mib", e.mem_mib), ("timeout_ms", e.timeout_ms)] {
        if let Some(v) = v {
            defaults[k] = json!(v);
        }
    }
    let mut body = json!({"source": {"sandbox": e.sandbox}});
    if defaults.as_object().is_some_and(|d| !d.is_empty()) {
        body["sandbox"] = defaults;
    }
    body
}

/// What `environment save` says of capabilities, on every save (proposal 0016, `R-106`).
const SAVE_CARRIES_NO_CAPABILITIES: &str =
    "capabilities are not carried into a saved environment: a sandbox made from it gets what its start names (--grant NAME, a recipe's lists), or your client's default grant set";

/// `/v1/environments/<name>`.
fn env_path(name: &str) -> String {
    format!("/v1/environments/{}", pct(name, false))
}

/// A resume's body: only what was given.
/// `logs`'s query: `?tail_bytes=N`, `?follow=false`, both joined by `&`, or nothing.
fn logs_query(tail: Option<u64>, no_follow: bool) -> String {
    let mut q: Vec<String> = Vec::new();
    if let Some(t) = tail {
        q.push(format!("tail_bytes={t}"));
    }
    if no_follow {
        q.push("follow=false".into());
    }
    if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) }
}

fn resume_body(disk_mib: Option<u64>, timeout_ms: Option<SessionTimeout>, wait_ms: Option<u64>, grants: Option<&GrantSel>) -> Value {
    let mut body = json!({});
    if let Some(d) = disk_mib {
        body[fields::DISK] = json!(d);
    }
    if let Some(t) = timeout_ms {
        body["timeout_ms"] = Value::from(t);
    }
    if let Some(sel) = grants {
        grants_into(&mut body, sel);
    }
    if let Some(ms) = wait_ms {
        body["wait_ms"] = json!(ms);
    }
    body
}

fn grants_into(body: &mut Value, sel: &GrantSel) {
    match sel {
        GrantSel::Grants(g) => body["grants"] = json!(g),
        GrantSel::Set(s) => body["grant_set"] = json!(s),
        GrantSel::None => body["grants"] = json!([]),
    }
}

fn env_map(env: &[(String, String)]) -> Value {
    Value::Object(env.iter().map(|(k, v)| (k.clone(), json!(v))).collect::<Map<_, _>>())
}

/// A command's stream, written out as it comes: the data to stdout and stderr
/// (or the lines themselves, with --json). Its exit status for this program.
async fn stream_out(c: &Client, resp: hyper::Response<hyper::body::Incoming>, json_out: bool) -> i32 {
    stream_out_ended(c, resp, json_out, &mut RunEnd::default()).await
}

/// What an attached run's stream left behind: whether it ended with the command's own non-zero
/// exit code, and whether the last byte written to stderr for the command left a line open.
#[derive(Default)]
struct RunEnd {
    failed: bool,
    /// The stream broke off before the command's end.
    broke: bool,
    /// The broker said that it broke off between it and the sandbox.
    cut_there: bool,
    stderr_open: bool,
    /// The command's exit code, when it ended with one and did not time out.
    code: Option<i64>,
    /// Bytes written to stdout, bytes written to stderr, and the first of those (at most
    /// `HEAD_KEPT`): enough to tell whether the agent's exec line was all the command printed.
    out_bytes: usize,
    err_bytes: usize,
    err_head: Vec<u8>,
}

/// More than the agent's exec line can be (it writes into a 1 KiB buffer).
const HEAD_KEPT: usize = 1100;

impl RunEnd {
    /// Whether the run ended because `program` is not in the sandbox: it exited 127, and all it
    /// printed is the agent's line `hostside-agent: exec <program>: 2` (2 is ENOENT). The agent
    /// writes that line when `exec` fails, before the program runs, so the program has printed
    /// nothing; a program that prints such a line itself prints it after starting and exits as it
    /// likes, and one that printed anything else too is not taken for a missing one.
    fn program_not_found(&self, program: &str) -> bool {
        self.code == Some(127)
            && self.out_bytes == 0
            && self.err_bytes == self.err_head.len()
            && self.err_head == format!("hostside-agent: exec {program}: {}\n", libc::ENOENT).as_bytes()
    }
}

/// [`stream_out`], and what the stream ended with.
async fn stream_out_ended(c: &Client, resp: hyper::Response<hyper::body::Incoming>, json_out: bool, run_end: &mut RunEnd) -> i32 {
    let mut so = std::io::stdout();
    let mut se = std::io::stderr();
    let end = ndjson::follow(resp.into_body(), |l, bytes| {
        if json_out {
            let _ = so.write_all(bytes);
            let _ = so.write_all(b"\n");
            let _ = so.flush();
            return;
        }
        if let Line::Out { stderr, data } = l {
            if *stderr && !data.is_empty() {
                run_end.stderr_open = !data.ends_with('\n');
            }
            if *stderr {
                run_end.err_bytes += data.len();
                let room = HEAD_KEPT.saturating_sub(run_end.err_head.len());
                run_end.err_head.extend_from_slice(&data.as_bytes()[..data.len().min(room)]);
            } else {
                run_end.out_bytes += data.len();
            }
            let w: &mut dyn Write = if *stderr { &mut se } else { &mut so };
            let _ = w.write_all(data.as_bytes());
            let _ = w.flush();
        }
    })
    .await;
    run_end.failed = matches!(end, ndjson::End::Exit { code: Some(c), timed_out: false, .. } if c != 0);
    run_end.cut_there = matches!(&end, ndjson::End::Error { code, .. } if code == "broker_upstream");
    run_end.broke = matches!(end, ndjson::End::Broke(_));
    run_end.code = match end {
        ndjson::End::Exit { code, timed_out: false, .. } => code,
        _ => None,
    };
    let (code, mut msg) = ndjson::outcome(&end);
    if let (ndjson::End::Broke(why), Some(host)) = (&end, c.ssh_host()) {
        if why == hostside_client::ssh::LOST {
            msg = Some(format!("the ssh connection to {host} was lost before the command's end"));
        }
    }
    if let Some(m) = msg {
        if !json_out || !matches!(end, ndjson::End::Error { .. }) {
            eprintln!("hostside: {m}");
        }
    }
    code
}

/// A console (SPEC.md, *The console*): its pieces to stdout as they come, and on stderr a
/// line when its start is left out. 0 when it ended with its last line; 1 otherwise (an error
/// line, a stream that broke), as for every call that is not a command's.
fn console_text(data: &str, terminal: bool) -> String {
    if !terminal { return data.to_string(); }
    data.split_inclusive(['\n', '\t']).map(|part| {
        if let Some(last) = part.chars().last().filter(|c| *c == '\n' || *c == '\t') {
            format!("{}{last}", hostside_frame::escape_terminal(&part[..part.len() - 1]))
        } else { hostside_frame::escape_terminal(part) }
    }).collect()
}

async fn console_out(resp: hyper::Response<hyper::body::Incoming>, json_out: bool) -> i32 {
    let mut so = std::io::stdout();
    let terminal = so.is_terminal();
    let end = ndjson::follow(resp.into_body(), |l, bytes| {
        if json_out {
            let _ = so.write_all(bytes);
            let _ = so.write_all(b"\n");
        } else if let Line::Console { data } = l {
            let _ = so.write_all(console_text(data, terminal).as_bytes());
        }
        let _ = so.flush();
    })
    .await;
    match end {
        ndjson::End::Cut(cut) => {
            if cut && !json_out {
                eprintln!("the console's start is left out: the host keeps its most recent part, or --tail asked for less");
            }
            0
        }
        ndjson::End::Error { code, message } => {
            if !json_out {
                eprintln!("hostside: {}: {}", hostside_frame::escape_terminal(&code), hostside_frame::escape_terminal(&message));
            }
            EXIT_REFUSED
        }
        ndjson::End::Exit { .. } | ndjson::End::Running => {
            eprintln!("hostside: the console stream ended with a command's last line");
            EXIT_REFUSED
        }
        ndjson::End::Broke(why) => {
            eprintln!("hostside: the console stream ended without its last line: {why}");
            EXIT_REFUSED
        }
    }
}

/// stderr as `environment build` writes it: hostside's lines, and the script's output between
/// them. On a pipe, both as they come, as they always were. On a terminal (progress.rs,
/// `wanted`), the script's output is not passed through: the status is drawn in place, and its
/// most recent line under it, and a failure says the last 20 lines of what it printed.
struct Say {
    /// The environment's name, the status's first words.
    name: String,
    /// `--json`: no in-place status (progress.rs, `wanted`).
    json: bool,
    /// When the build began: the status's elapsed time, and the end's `built in`, are from it
    /// (tokio's monotonic clock; this machine's wall clock steps back).
    start: tokio::time::Instant,
    /// The status's drawing, once the script runs.
    live: Option<progress::Live>,
    /// The recipe's `timeout`, the build's limit, when the recipe gives one.
    limit_ms: Option<u64>,
    /// Whether the environment existed before this build; a first build says so before the
    /// status starts.
    existed: Option<bool>,
    /// The script's output, for the status's line and a failure's tail.
    tails: progress::Tails,
}

impl Say {
    fn new(name: &str, json: bool) -> Say {
        Say {
            name: name.to_string(),
            json,
            start: tokio::time::Instant::now(),
            live: None,
            limit_ms: None,
            existed: None,
            tails: progress::Tails::default(),
        }
    }

    /// The status comes down, whatever the build's end was: the drawing stops, and the next
    /// line goes where the two were. Whether it was up.
    fn end(&mut self) -> bool {
        let was = self.live.is_some();
        if let Some(l) = self.live.take() {
            l.clear();
        }
        was
    }
}

impl hostside_client::build::Progress for Say {
    fn line(&mut self, s: &str) {
        match &self.live {
            // Around the drawing: the two lines come down, the line is printed, drawn again.
            Some(l) => l.around(&format!("hostside: {s}\n")),
            None => {
                let _ = writeln!(std::io::stderr(), "hostside: {s}");
            }
        }
    }
    fn output(&mut self, _stream: &str, data: &str) {
        self.tails.feed(data);
        match &self.live {
            // The line under the status is replaced as new lines come; nothing else is printed.
            Some(l) => {
                let last = self.tails.last().to_string();
                l.output(&last);
            }
            // On a pipe it passes through as it comes, as it always has.
            None => {
                let _ = std::io::stderr().write_all(data.as_bytes());
            }
        }
    }
    fn time_limit(&mut self, ms: Option<u64>) {
        self.limit_ms = ms;
    }
    fn env_existed(&mut self, existed: bool) {
        self.existed = Some(existed);
    }
    fn script_started(&mut self, label: &str) {
        // A first build says so, once, before the status starts: on a terminal and on a pipe.
        if self.existed == Some(false) {
            let _ = writeln!(
                std::io::stderr(),
                "hostside: first build of this environment; later starts reuse it until the recipe changes"
            );
        }
        if progress::wanted(self.json) {
            self.live = Some(progress::Live::start(&self.name, self.start, self.limit_ms, label));
        }
    }
    fn step_changed(&mut self, step: &str) {
        if let Some(l) = &self.live {
            l.step(step);
        }
    }
    fn failed(&mut self) {
        // A failure on a terminal: the status comes down, and what the script printed is said
        // (escaped, in full), before the failure's own lines. On a pipe the output went through
        // as it came, and is said once already; there is nothing to bring down.
        let Some(l) = self.live.take() else { return };
        l.clear();
        for line in self.tails.tail() {
            let _ = writeln!(std::io::stderr(), "{}", hostside_client::display::escape_display(&line));
        }
    }
    fn interrupted(&mut self) {
        // An end by a signal: the status comes down before the end's first line, and what the
        // script printed is not said again (on a pipe it went through as it came; on a
        // terminal the tail is a failure's, and an interrupt is no failure).
        if let Some(l) = self.live.take() {
            l.clear();
        }
    }
}

/// `environment build NAME DIR`: the library's build, with a signal's count for its two futures:
/// Ctrl-C, SIGTERM and SIGHUP stop it once; a second ends it at once, left as it is.
#[allow(clippy::too_many_arguments)]
async fn environment_build(g: &Global, name: &str, dir: &std::path::Path, if_changed: bool, wait_ms: Option<u64>, source: Option<hostside_client::recipe::Source<'_>>, json_out: bool, supply: &BuildSupply<'_>) -> i32 {
    match build_environment(g, name, dir, if_changed, wait_ms, source, json_out, supply, None).await {
        Ok(done) => {
            if json_out {
                // The environment as the broker sent it.
                raw(done.raw());
            } else {
                out(&format!("{}\n", done.line()));
            }
            0
        }
        Err(end) => {
            if let (true, Some(object)) = (json_out, &end.object) {
                raw(object.to_string().as_bytes());
            }
            end.code
        }
    }
}

/// A build that did not end well, its lines said: the exit status, and the object `--json` prints
/// (none for a usage error).
struct BuildEnd {
    code: i32,
    object: Option<Value>,
}

/// The build itself: a failure's lines are printed, on stderr. Its object, like the success, is the
/// caller's to print.
#[allow(clippy::too_many_arguments)]
async fn build_environment(g: &Global, name: &str, dir: &std::path::Path, if_changed: bool, wait_ms: Option<u64>, source: Option<hostside_client::recipe::Source<'_>>, json_out: bool, supply: &BuildSupply<'_>, replaces: Option<&hostside_client::build::Replaces<'_>>) -> Result<hostside_client::build::Done, BuildEnd> {
    use hostside_client::build::{self, Failed, Outcome, Step};
    use tokio::signal::unix::{signal, SignalKind};
    let (tx, mut stop_rx) = tokio::sync::watch::channel(0u32);
    let mut second_rx = tx.subscribe();
    // Scoped to the build: when it has returned, a signal is the caller's (`up` has more steps).
    let listener = match (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), signal(SignalKind::hangup())) {
        (Ok(mut int), Ok(mut term), Ok(mut hup)) => {
            tokio::spawn(async move {
                loop {
                    tokio::select! { _ = int.recv() => {}, _ = term.recv() => {}, _ = hup.recv() => {} }
                    tx.send_modify(|n| *n += 1);
                }
            })
        }
        _ => {
            eprintln!("hostside: signals: cannot be listened to");
            let mut f = Failed::start();
            f.outcome = Outcome::Refused;
            f.step = Step::Recipe;
            f.lines = vec!["signals: cannot be listened to".into()];
            return Err(BuildEnd { code: 1, object: Some(f.to_json()) });
        }
    };
    let hook = |r: &hostside_client::recipe::Recipe, st: &Value, unchanged: bool| supply_build(r, st, supply, unchanged);
    let on_created = || -> Result<(), String> {
        if supply.build_carries_own.get() {
            if let Some(p) = supply.pending.borrow_mut().take() {
                p.remember().map_err(|e| format!("approval was not remembered: {e}"))?;
            }
        }
        Ok(())
    };
    let req = build::Request { name, dir, if_changed, wait_ms, source, replaces, supply: Some(&hook), on_created: Some(&on_created) };
    let mut say = Say::new(name, json_out);
    let stop = async move {
        let _ = stop_rx.wait_for(|n| *n >= 1).await;
    };
    let again = async move {
        let _ = second_rx.wait_for(|n| *n >= 2).await;
    };
    let result = build::build(|| client(g), &req, &mut say, stop, again).await;
    listener.abort();
    // The status comes down, whatever the end was; the end's own lines go where it was (HS-221).
    let status_was_up = say.end();
    if status_was_up {
        if let Ok(done) = &result {
            let ms = say.start.elapsed().as_millis() as u64;
            eprintln!("hostside: environment {}  built in {}", done.line(), progress::elapsed_text(ms));
        }
    }
    match result {
        Ok(done) => Ok(done),
        Err(f) => {
            for l in &f.stderr {
                eprintln!("hostside: {l}");
            }
            // A usage error of the hook's (its line said): exit 2 and no object, as any.
            if supply.usage.get() {
                return Err(BuildEnd { code: 2, object: None });
            }
            Err(BuildEnd { code: f.exit() as i32, object: Some(f.to_json()) })
        }
    }
}

/// `git push`: the library's push, with a signal's count for its two futures, as the build's:
/// Ctrl-C, SIGTERM and SIGHUP stop it once, between two of its steps; a second ends it at
/// once, left as it is. The broker's refusal is passed on, as every command does; the socket
/// is looked for first, as for every command but the build. With `up` (its push, said on one line)
/// the object `--json` prints is put there, not printed.
async fn git_push(g: &Global, p: &GitPush, json_out: bool, up: Option<&mut Option<Value>>) -> Result<i32, Error> {
    use hostside_client::git::push::{self, Request};
    use tokio::signal::unix::{signal, SignalKind};
    let (tx, mut stop_rx) = tokio::sync::watch::channel(0u32);
    let mut second_rx = tx.subscribe();
    let listener = match (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), signal(SignalKind::hangup())) {
        (Ok(mut int), Ok(mut term), Ok(mut hup)) => {
            tokio::spawn(async move {
                loop {
                    tokio::select! { _ = int.recv() => {}, _ = term.recv() => {}, _ = hup.recv() => {} }
                    tx.send_modify(|n| *n += 1);
                }
            })
        }
        _ => {
            eprintln!("hostside: signals: cannot be listened to");
            let f = push::Failed { lines: vec!["signals: cannot be listened to".into()], ..Default::default() };
            if let Some(object) = up {
                *object = Some(f.to_json());
            } else if json_out {
                raw(f.to_json().to_string().as_bytes());
            }
            return Ok(EXIT_REFUSED);
        }
    };
    let req = Request { name: &p.name, dir: &p.dir, refspec: p.refspec.as_deref(), history: p.history, force: p.force };
    let c = client(g).map_err(Error::other)?;
    // Pinned: the push polls them by `&mut` between its steps.
    let stop = Box::pin(async move {
        let _ = stop_rx.wait_for(|n| *n >= 1).await;
    });
    let again = Box::pin(async move {
        let _ = second_rx.wait_for(|n| *n >= 2).await;
    });
    // Scoped to the push: `up` has steps after it, and a signal there is `up`'s.
    let r = match up {
        Some(object) => push::run_up(&c, &req, stop, again).await.map(|(code, v)| {
            *object = Some(v);
            code
        }),
        None => push::run(&c, &req, json_out, stop, again).await,
    };
    listener.abort();
    r
}

/// `git fetch`: the library's fetch, with a signal's count for its two futures, as the push's.
async fn git_fetch(g: &Global, f: &GitFetch, json_out: bool) -> Result<i32, Error> {
    use hostside_client::git::fetch::{self, Failed, Request};
    use tokio::signal::unix::{signal, SignalKind};
    let (tx, mut stop_rx) = tokio::sync::watch::channel(0u32);
    let mut second_rx = tx.subscribe();
    match (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), signal(SignalKind::hangup())) {
        (Ok(mut int), Ok(mut term), Ok(mut hup)) => {
            tokio::spawn(async move {
                loop {
                    tokio::select! { _ = int.recv() => {}, _ = term.recv() => {}, _ = hup.recv() => {} }
                    tx.send_modify(|n| *n += 1);
                }
            });
        }
        _ => {
            eprintln!("hostside: signals: cannot be listened to");
            if json_out {
                let f = Failed { lines: vec!["signals: cannot be listened to".into()], ..Default::default() };
                raw(f.to_json().to_string().as_bytes());
            }
            return Ok(EXIT_REFUSED);
        }
    }
    let req = Request { name: &f.name, dir: &f.dir, refspec: f.refspec.as_deref(), force: f.force, uncommitted: f.uncommitted };
    let c = client(g).map_err(Error::other)?;
    // Pinned: the fetch polls them by `&mut` between its steps.
    let stop = Box::pin(async move {
        let _ = stop_rx.wait_for(|n| *n >= 1).await;
    });
    let again = Box::pin(async move {
        let _ = second_rx.wait_for(|n| *n >= 2).await;
    });
    fetch::run(&c, &req, json_out, stop, again).await
}

/// The commands on the caller's own capabilities file: no broker is asked (proposal 0016, `R-109`).
/// `None` for any other command.
fn on_the_callers_file(cmd: &Cmd, json_out: bool) -> Result<Option<i32>, Error> {
    match cmd {
        Cmd::Capabilities => {
            let path = own::caller_path().map_err(Error::other)?;
            let mine = own::load_caller().map_err(Error::other)?.map(|(mine, _)| mine).filter(|m| !m.names().is_empty());
            if json_out {
                raw(json!({"capabilities": mine.map(|m| m.listed()).unwrap_or_default()}).to_string().as_bytes());
                return Ok(Some(0));
            }
            match mine {
                Some(mine) => out(&mine.capabilities_table(style::enabled(style::Stream::Stdout)).map_err(Error::other)?),
                None => eprintln!("hostside: {} has no capabilities; hostside capabilities import FILE adds some", own::escaped_path(&path)),
            }
            Ok(Some(0))
        }
        Cmd::CapabilitiesImport { file, trust } if json_out => {
            let (object, refused) = own::import_json(file, trust.as_deref()).map_err(Error::other)?;
            raw(object.to_string().as_bytes());
            match refused {
                Some(why) => Err(Error::other(why)),
                None => Ok(Some(0)),
            }
        }
        Cmd::CapabilitiesImport { file, trust } => {
            let added = own::import(file, trust.as_deref()).map_err(Error::other)?;
            eprintln!("hostside: added {} to {}", added.iter().map(|n| hostside_client::display::escape_display(n)).collect::<Vec<_>>().join(", "), own::caller_path().map(|p| own::escaped_path(&p)).unwrap_or_default());
            Ok(Some(0))
        }
        Cmd::CapabilitiesReview { file } if json_out => {
            raw(own::review_json(file).map_err(Error::other)?.to_string().as_bytes());
            Ok(Some(0))
        }
        Cmd::CapabilitiesReview { file } => {
            out(&own::review(file).map_err(Error::other)?);
            Ok(Some(0))
        }
        _ => Ok(None),
    }
}

/// `environment save`: the save, and that no capability goes with it.
async fn environment_save(c: &Client, e: &EnvSave, json_out: bool) -> Result<i32, Error> {
    // 201 when the name was new, 200 when it replaced one.
    let body = environment_body(e);
    let resp = c.send(Method::PUT, &env_path(&e.name), Some((bytes::Bytes::from(body.to_string()), "application/json"))).await?;
    let status = resp.status();
    let bytes = api::read_all(resp.into_body()).await?;
    if !status.is_success() {
        return Err(api::refusal(status.as_u16(), bytes));
    }
    // Proposal 0016, `R-106`: an environment saved from a sandbox keeps no capability.
    eprintln!("hostside: {SAVE_CARRIES_NO_CAPABILITIES}");
    if json_out {
        raw(&bytes);
    } else {
        let v: Value = serde_json::from_slice(&bytes).map_err(|e| Error::other(format!("the broker's answer is not JSON: {e}")))?;
        out(&show::environment_saved(&v, status.as_u16() == 201));
    }
    Ok(0)
}

/// `profile BOX NAMES`: the network stated whole, and which own hosts that took away.
async fn profile_set(c: &Client, name: &str, profiles: &[String], allow: &[String], json_out: bool) -> Result<i32, Error> {
    let body = profile_body(profiles, allow);
    // A change states the whole network: it takes away the host names of the sandbox's
    // own that it does not repeat. Say which, when it did (advisory: read before the
    // change, and nothing is said if that read does not answer).
    let (mut taken, grants) = match c.json(Method::GET, &sb(name, ""), None).await {
        Ok((v, _)) => own_and_grants(&v),
        Err(_) => Default::default(),
    };
    taken.retain(|h| !allow.iter().any(|a| a.eq_ignore_ascii_case(h)));
    let (v, bytes) = c.json(Method::PUT, &sb(name, "/profile"), Some(&body)).await?;
    if json_out {
        raw(&bytes);
    } else {
        out(&show::changed(&v));
    }
    if !taken.is_empty() {
        eprintln!("hostside: {name}: taken from its own hosts: {}; --add-allow puts them back", taken.iter().map(|h| hostside_frame::escape_terminal(h)).collect::<Vec<_>>().join(", "));
    }
    if !grants.is_empty() {
        eprintln!("hostside: {name}: its network grants are withdrawn: {}", grants.iter().map(|g| hostside_frame::escape_terminal(g)).collect::<Vec<_>>().join(", "));
    }
    Ok(0)
}

/// `profile BOX --add-allow HOST`: the hosts added to its own, the rest as it is.
async fn profile_add(c: &Client, name: &str, hosts: &[String], json_out: bool) -> Result<i32, Error> {
    // The sandbox's profiles and own hosts as it says them, with these added, stated
    // whole; the broker judges it as any profile change. Names compare as it keeps
    // them, in lower case.
    let (v, _) = c.json(Method::GET, &sb(name, ""), None).await?;
    // A profile change removes every named grant, and `profiles` and `allow` say theirs too.
    let (_, grants) = own_and_grants(&v);
    if !grants.is_empty() {
        let name = hostside_client::display::escape_display(name);
        return Err(Error::other(format!("{name} has network grants ({}), which a profile change would withdraw: hostside open {name} NAME --allow HOST adds hosts beside them; nothing was changed", grants.join(", "))));
    }
    let profiles = strings(v.get("profiles"));
    if profiles.is_empty() {
        // Sending the hosts alone would put the sandbox on deny-all.
        return Err(Error::other(format!("the broker names no profiles for {}: nothing was changed", hostside_client::display::escape_display(name))));
    }
    let mut own = strings(v.get("allow"));
    let asked: std::collections::BTreeSet<String> = hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
    let (already, added): (Vec<String>, Vec<String>) = asked.into_iter().partition(|h| own.contains(h));
    own.extend(added.iter().cloned());
    let (v, bytes) = c.json(Method::PUT, &sb(name, "/profile"), Some(&profile_body(&profiles, &own))).await?;
    if json_out {
        raw(&bytes);
    } else {
        out(&show::changed(&v));
    }
    for (what, names) in [("added to its own hosts", added), ("already among its own hosts", already)] {
        if !names.is_empty() {
            eprintln!("hostside: {name}: {what}: {}", names.iter().map(|h| hostside_frame::escape_terminal(h)).collect::<Vec<_>>().join(", "));
        }
    }
    Ok(0)
}

/// `grants BOX --add NAME --remove NAME`.
async fn grants_edit(c: &Client, name: &str, add: &[String], remove: &[String], for_ms: Option<u64>, json_out: bool) -> Result<i32, Error> {
    // The sandbox's granted names, as it says them, with these added and taken out; the
    // broker judges each name as a grants change does (proposal 0016, `R-110`).
    // A name already as asked changes nothing and says so (the owner's word, 2026-12-18);
    // the others are changed.
    let esc = hostside_client::display::escape_display;
    let (v, got) = c.json(Method::GET, &sb(name, ""), None).await?;
    let mut names = strings(v.get("grants"));
    let mut same = Vec::new();
    // With `--for`, an added name already granted is written again with its new limit: a change.
    for n in remove {
        match names.iter().position(|g| g == n) {
            Some(i) => {
                names.remove(i);
            }
            None => same.push(format!("{} is not granted", esc(n))),
        }
    }
    for n in add {
        if !names.contains(n) {
            names.push(n.clone());
        } else if for_ms.is_none() {
            same.push(format!("{} is already granted", esc(n)));
        }
    }
    let changed = same.len() < add.len() + remove.len();
    if changed {
        names.sort();
        // The list is written whole: the kept names carry what is left of their limits, the
        // added ones get `--for` (proposal 0016, `R-101`).
        let mut body = json!({"grants": names});
        limit_grants(&mut body, &v.get("until").cloned().unwrap_or(Value::Null), add, for_ms);
        let (v, bytes) = c.json(Method::PUT, &sb(name, "/grants"), Some(&body)).await?;
        if json_out {
            raw(&bytes);
        } else {
            out(&show::changed(&v));
        }
    } else if json_out {
        // Nothing asked of the broker but the read: its answer, as it came.
        raw(&got);
    }
    for l in &same {
        eprintln!("hostside: {l}");
    }
    Ok(0)
}

/// `renew`: fresh keys for what the sandbox holds from its client.
async fn renew(c: &Client, name: &str, allow_open_key_file: bool, json_out: bool) -> Result<i32, Error> {
    // The names the sandbox holds from its client, looked up in the caller's own file
    // alone, and sent as they are now with the keys their sources give now (proposal
    // 0016, `R-112`): the host takes the keys only if the definitions are the ones the
    // sandbox holds. Nothing is asked: what it holds was approved at its start.
    let esc = hostside_client::display::escape_display;
    let shown = esc(name);
    let (v, _) = c.json(Method::GET, &sb(name, ""), None).await?;
    let held = strings(v.get("own"));
    let listed = || held.iter().map(|n| esc(n)).collect::<Vec<_>>().join(", ");
    if held.is_empty() {
        return Err(Error::other(format!("{shown} holds no capability of yours, so it has no keys to renew")));
    }
    // Before the file is read and any key source runs: a client the host does not let
    // send capabilities of its own renews none.
    let st = c.json(Method::GET, "/v1/status", None).await?.0;
    if !hostside_client::preflight::may_own(&st) {
        return Err(Error::other(format!("{shown} holds {} of yours, and this client may not send capabilities of its own: nothing was renewed", listed())));
    }
    let Some((mine, path)) = own::load_caller().map_err(Error::other)? else {
        return Err(Error::other(format!("{shown} holds {} of yours, and you have no capabilities file ({}): nothing was renewed; hostside stop {shown}, then hostside resume {shown}, starts it without them", listed(), own::caller_path().map(|p| own::escaped_path(&p)).unwrap_or_default())));
    };
    // Before any key source runs: a held name the file no longer has.
    if let Some(gone) = held.iter().find(|n| !mine.has(n)) {
        return Err(Error::other(format!(
            "{}: {shown} holds it from you, and your capabilities file ({}) no longer has it: nothing was renewed; hostside stop {shown}, then hostside resume {shown}, starts it without it",
            esc(gone),
            own::escaped_path(&path)
        )));
    }
    let chosen = mine.select(&held).map_err(Error::other)?;
    let part = chosen.resolve(allow_open_key_file, std::time::Duration::from_secs(30)).map_err(Error::other)?;
    let names: Vec<String> = part.0.get("keys").and_then(Value::as_object).map(|o| o.keys().map(|n| esc(n)).collect()).unwrap_or_default();
    if names.is_empty() {
        return Err(Error::other(format!("none of what {shown} holds from you takes a key ({})", listed())));
    }
    match c.json(Method::PUT, &sb(name, "/own/keys"), Some(&part.0)).await {
        Ok(_) => {}
        Err(Error::Broker { code, extra, .. }) if code == "broker_own_refused" && extra.iter().any(|(k, v)| k == "word" && v == "changed") => {
            let place = extra.iter().find(|(k, _)| k == "where").map(|(_, v)| esc(v)).unwrap_or_default();
            return Err(Error::other(format!(
                "{place} in your capabilities file is not the one {shown} holds, so its keys were not renewed ({shown} keeps the keys it had): a renewal takes fresh keys for the same definitions; hostside stop {shown}, then hostside resume {shown}, starts it with what your file has now"
            )));
        }
        Err(e) => return Err(e),
    }
    if !json_out {
        out(&format!("{shown} keys renewed: {}\n", names.join(", ")));
    }
    Ok(0)
}

/// `resume`: what each name is supplied by, the limits it keeps, and the start.
#[allow(clippy::too_many_arguments)]
async fn resume(c: &Client, name: &str, disk_mib: Option<u64>, timeout_ms: Option<SessionTimeout>, wait_ms: Option<u64>, grants: Option<&GrantSel>, for_ms: Option<u64>, own: &args::OwnArgs, json_out: bool) -> Result<i32, Error> {
    let mut body = resume_body(disk_mib, timeout_ms, wait_ms, grants);
    let (fields, read, pending) = supply_resume(c, name, grants, own).await?;
    // `--grant-set` and `--no-grants` replace the stored names, and keep no limit: nothing
    // is carried (a body that still writes `grants` out, for a `--hold`, included).
    let until = match grants {
        Some(GrantSel::Set(_)) | Some(GrantSel::None) => Value::Null,
        _ => read.get("until").cloned().unwrap_or(Value::Null),
    };
    if let Some(fields) = fields {
        if let Some(o) = body.as_object_mut() {
            o.remove("grant_set");
            o.extend(fields);
        }
    }
    let stated = match grants {
        Some(GrantSel::Grants(g)) => g.clone(),
        _ => Vec::new(),
    };
    limit_grants(&mut body, &until, &stated, for_ms);
    let answer = wait_for_room(wait_ms, || eprintln!("hostside: {WAITING_FOR_ROOM}"), c.json(Method::POST, &sb(name, "/resume"), Some(&body))).await;
    let (v, bytes) = answer.inspect_err(|e| {
        if e.may_have_been_done() {
            say_resume_unanswered(name);
        }
    })?;
    remember_approval(pending);
    if json_out {
        raw(&bytes);
    } else {
        out(&show::changed(&v));
    }
    Ok(0)
}

/// `logs`: a command's output, the newest command's when none is named.
async fn logs(c: &Client, name: &str, id: Option<String>, tail: Option<u64>, no_follow: bool, json_out: bool) -> Result<i32, Error> {
    let id = match id {
        Some(id) => id,
        None => {
            let (v, _) = c.json(Method::GET, &sb(name, "/commands"), None).await?;
            let id = newest_command(&v).ok_or_else(|| Error::other(format!("{name} has run no command")))?;
            say(&format!("hostside: the newest command is {}", hostside_frame::escape_terminal(&id)));
            id
        }
    };
    let mut path = sb(name, &format!("/commands/{}/logs", pct(&id, false)));
    path.push_str(&logs_query(tail, no_follow));
    let resp = c.open(Method::GET, &path, None).await?;
    Ok(stream_out(c, resp, json_out).await)
}

/// `run`: the command, attached or detached, and what is said when it failed.
async fn run_command(c: &Client, r: &Run, json_out: bool) -> Result<i32, Error> {
    let mut body = json!({"command": r.argv[0], "args": r.argv[1..]});
    if let Some(cwd) = &r.cwd {
        body["cwd"] = json!(cwd);
    }
    if !r.env.is_empty() {
        body["env"] = env_map(&r.env);
    }
    if r.sudo {
        body["sudo"] = json!(true);
    }
    if let Some(t) = r.timeout_ms {
        body["timeout_ms"] = json!(t);
    }
    if r.detach {
        body["detach"] = json!(true);
        let (v, bytes) = c.json(Method::POST, &sb(&r.name, "/commands"), Some(&body)).await?;
        if json_out {
            raw(&bytes);
        } else {
            let id = v.get("id").and_then(Value::as_str).unwrap_or("");
            out(&format!("{id}\n"));
            say(&detached_hint(&r.name, id));
        }
        return Ok(0);
    }
    // The hint reads the sandbox's refused connections before the command and after a
    // failed one; with --json nothing is read or said.
    let before = if json_out { None } else { refused_connections(c, &r.name).await };
    // Kept across the second read: tokio's handler is installed, so without a receiver a
    // Ctrl-C there would be swallowed.
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).map_err(|e| Error::other(format!("signals: {e}")))?;
    let mut end = RunEnd::default();
    let code = run_attached(c, &r.name, &body, json_out, &mut end).await?;
    if !json_out && end.program_not_found(&r.argv[0]) {
        say(&format!("hostside: {} was not found in the sandbox", r.argv[0]));
    }
    if end.failed {
        if let Some(before) = before {
            let after = tokio::select! {
                biased;
                a = refused_connections(c, &r.name) => a,
                _ = int.recv() => None,
            };
            if let Some(n) = after.filter(|a| *a > before).map(|a| a - before) {
                // The command's last stderr byte may not end a line.
                let glue = if end.stderr_open { "\n" } else { "" };
                let _ = writeln!(
                    std::io::stderr(),
                    "{glue}hostside: {n} connection{} {} refused while this ran; hostside network {} lists them",
                    if n == 1 { "" } else { "s" },
                    if n == 1 { "was" } else { "were" },
                    r.name
                );
            }
        }
    }
    Ok(code)
}

/// `cp`: one side is in a sandbox, the other here.
async fn copy(c: &Client, from: Loc, to: Loc, json_out: bool) -> Result<i32, Error> {
    match (from, to) {
        (Loc::Local(l), Loc::Remote { name, path }) => {
            if let Some(line) = cp::upload(c, &l, &name, &path).await? {
                if !json_out {
                    say(&line);
                }
            }
        }
        (Loc::Remote { name, path }, Loc::Local(l)) => {
            if let Some(line) = cp::download(c, &name, &path, &l).await? {
                if !json_out {
                    say(&line);
                }
            }
        }
        _ => unreachable!("the parser takes one side of each"),
    }
    Ok(0)
}

async fn run(g: &Global, cmd: Cmd) -> Result<i32, Error> {
    // One name two ways on one command line is a contradiction: a usage error naming it, before
    // anything is asked of the broker.
    if let Some(line) = two_ways(&cmd) {
        eprintln!("hostside: {line}");
        return Ok(2);
    }
    // `--for` limits names: one with no `--add` or `--grant` to limit is a usage error too.
    if for_without_name(&cmd) {
        eprintln!("hostside: --for limits the names of --add or --grant, and this command has none");
        return Ok(2);
    }
    // The build looks for the socket itself, after its recipe is read (docs/cli.md, step 2).
    if let Cmd::EnvironmentBuild { name, dir, source, dry_run: true, .. } = &cmd {
        return Ok(dry_run(name, dir, source.as_deref(), g.json));
    }
    if let Cmd::EnvironmentBuild { name, dir, if_changed, wait_ms, source, trust, allow_open_key_file, .. } = &cmd {
        let supply = BuildSupply::new(supply::Whose::Checkout(checkout_of(dir)), approval_host(g), trust.as_deref(), *allow_open_key_file, None);
        return Ok(environment_build(g, name, dir, *if_changed, *wait_ms, source.as_deref().map(hostside_client::recipe::Source::Given), g.json, &supply).await);
    }
    // The operator's switch: the control socket, never the client's.
    if let Cmd::Drain { for_secs, reason, wait, off } = &cmd {
        return Ok(drain::run(g, *for_secs, reason.clone(), *wait, *off).await);
    }
    // The caller's own file: no broker is asked (proposal 0016, `R-109`).
    if let Some(code) = on_the_callers_file(&cmd, g.json)? {
        return Ok(code);
    }
    if let Cmd::Up { name, wait_ms, task, keep, no_keep, trust, allow_open_key_file, grant, for_ms, hold } = &cmd {
        let mut told = UpTold::default();
        let r = up(g, name.as_deref(), *wait_ms, task.as_deref(), *keep, *no_keep, trust.as_deref(), *allow_open_key_file, grant, *for_ms, hold, &mut told).await;
        return if g.json { up_json(r, told) } else { r };
    }
    // The fetch and the push: their own exit statuses, with a signal's count.
    if let Cmd::GitFetch(f) = &cmd {
        return git_fetch(g, f, g.json).await;
    }
    // The push: its own exit statuses, with a signal's count.
    if let Cmd::GitPush(p) = &cmd {
        return git_push(g, p, g.json, None).await;
    }
    let c = client(g).map_err(Error::other)?;
    let json_out = g.json;
    // A call whose answer is printed: as it came with --json, else as `human` writes it.
    macro_rules! show {
        ($method:expr, $path:expr, $body:expr, $human:expr) => {{
            let (v, bytes) = c.json($method, &$path, $body).await?;
            if json_out {
                raw(&bytes);
            } else {
                out(&$human(&v));
            }
            Ok(0)
        }};
    }
    match cmd {
        Cmd::Schema | Cmd::Completions { .. } => unreachable!("answered before a socket is looked for"),
        Cmd::Drain { .. } => unreachable!("answered on the control socket, before a client's is looked for"),
        Cmd::Status => show!(Method::GET, "/v1/status", None, show::status),
        Cmd::Ls { quiet } => {
            let (v, bytes) = c.json(Method::GET, "/v1/sandboxes", None).await?;
            if json_out {
                raw(&bytes)
            } else if quiet {
                out(&show::sandbox_names(&v))
            } else {
                out(&show::sandboxes(&v))
            }
            Ok(0)
        }
        Cmd::Show { name } => show!(Method::GET, sb(&name, ""), None, show::sandbox),
        Cmd::Network { name } => show!(Method::GET, sb(&name, "/network"), None, show::network),
        Cmd::New(n) => {
            new_sandbox(&c, n, json_out, None).await?;
            Ok(0)
        }
        Cmd::Protect { name } => {
            show!(Method::PUT, sb(&name, "/protected"), Some(&json!({"protected": true})), show::changed)
        }
        Cmd::Unprotect { name } => {
            show!(Method::PUT, sb(&name, "/protected"), Some(&json!({"protected": false})), show::changed)
        }
        Cmd::Stop { name } => {
            let (v, bytes) = c.json(Method::POST, &sb(&name, "/stop"), None).await?;
            if json_out {
                raw(&bytes)
            } else {
                out(&show::stopped(&v));
                if let Some(advice) = show::memory_advice(&v) {
                    say(&advice);
                }
            }
            Ok(0)
        }
        Cmd::Export(opts) => bundle::run_export(&c, &opts, json_out).await,
        Cmd::Import(opts) => bundle::run_import(&c, &opts, json_out).await,
        Cmd::Rm { name } => {
            c.call(Method::DELETE, &sb(&name, ""), None).await?;
            if !json_out {
                say(&format!("deleted {name}"));
            }
            Ok(0)
        }
        Cmd::EnvironmentSave(e) => environment_save(&c, &e, json_out).await,
        Cmd::EnvironmentLs => show!(Method::GET, "/v1/environments", None, show::environments),
        Cmd::EnvironmentShow { name } => show!(Method::GET, env_path(&name), None, show::environment),
        Cmd::EnvironmentBuild { .. } | Cmd::Up { .. } | Cmd::GitPush(_) | Cmd::GitFetch(_) => unreachable!("run's first lines take them"),
        Cmd::EnvironmentRm { name } => {
            c.call(Method::DELETE, &env_path(&name), None).await?;
            Ok(0)
        }
        Cmd::Extend { name, ms } => {
            // With no duration: the client's own extend cap, as /v1/status says it (the broker
            // clamps that to what is left of the session's lifetime). No number of this client's.
            let ms = match ms {
                Some(ms) => ms,
                None => {
                    let (st, _) = c.json(Method::GET, "/v1/status", None).await?;
                    st.pointer("/caps/extend_max_ms").and_then(Value::as_u64).filter(|&m| m > 0).ok_or_else(|| {
                        Error::other("the broker's status names no extend cap: give a DURATION (hostside extend BOX 10m)")
                    })?
                }
            };
            show!(Method::POST, sb(&name, "/extend"), Some(&json!({"ms": ms})), show::changed)
        }
        Cmd::Open { name, grant, profiles, allow, for_ms, until } => {
            let mut body = json!({});
            match profiles.as_slice() {
                [] => {}
                [one] => body["profile"] = json!(one),
                more => body["profiles"] = json!(more),
            }
            if !allow.is_empty() {
                body["allow"] = json!(allow);
            }
            match (for_ms, until) {
                (Some(ms), _) => body["for_ms"] = json!(ms),
                (None, Some(t)) => body["until"] = json!(t),
                (None, None) => unreachable!("clap requires --for or --until"),
            }
            show!(Method::PUT, sb(&name, &format!("/network/grants/{}", pct(&grant, false))), Some(&body), show::changed)
        }
        Cmd::Close { name, grant } => show!(Method::DELETE, sb(&name, &format!("/network/grants/{}", pct(&grant, false))), None, show::changed),
        Cmd::Profile { name, profiles, allow } => profile_set(&c, &name, &profiles, &allow, json_out).await,
        Cmd::ProfileAdd { name, hosts } => profile_add(&c, &name, &hosts, json_out).await,
        Cmd::Grants { name, sel, for_ms } => {
            let mut body = json!({});
            grants_into(&mut body, &sel);
            // The list stated whole carries no limit of the sandbox's: only `--for` gives one.
            let stated = match &sel {
                GrantSel::Grants(g) => g.clone(),
                _ => Vec::new(),
            };
            limit_grants(&mut body, &Value::Null, &stated, for_ms);
            show!(Method::PUT, sb(&name, "/grants"), Some(&body), show::changed)
        }
        Cmd::GrantsEdit { name, add, remove, for_ms } => grants_edit(&c, &name, &add, &remove, for_ms, json_out).await,
        Cmd::Renew { name, allow_open_key_file } => renew(&c, &name, allow_open_key_file, json_out).await,
        Cmd::Resume { name, disk_mib, timeout_ms, wait_ms, grants, for_ms, own } => {
            resume(&c, &name, disk_mib, timeout_ms, wait_ms, grants.as_ref(), for_ms, &own, json_out).await
        }
        Cmd::Notices { wait_ms, name: Some(name) } => {
            let v = notices_of(&c, &name, wait_ms).await?;
            if json_out {
                raw(v.to_string().as_bytes());
            } else {
                out(&show::notices(&v));
            }
            Ok(0)
        }
        Cmd::Notices { wait_ms, name: None } => {
            // Whole seconds, as the API takes them: a part of one is a whole one.
            let path = match wait_ms {
                Some(ms) => format!("/v1/notices?wait={}", ms.div_ceil(1000)),
                None => "/v1/notices".to_string(),
            };
            show!(Method::GET, path, None, show::notices)
        }
        Cmd::NoticesAck { ids } => {
            // One at a time, in the order given; the first refusal ends it (the ones before it are
            // acked, the others are not: an ack is idempotent, and a notice not acked is listed again).
            for id in ids {
                c.call(Method::POST, &format!("/v1/notices/{id}/ack"), None).await?;
            }
            Ok(0)
        }
        Cmd::Cmds { name, id: None } => show!(Method::GET, sb(&name, "/commands"), None, show::commands),
        Cmd::Cmds { name, id: Some(id) } => {
            show!(Method::GET, sb(&name, &format!("/commands/{}", pct(&id, false))), None, show::command)
        }
        Cmd::Kill { name, id, signal } => {
            let body = signal.map(|s| json!({"signal": s}));
            c.call(Method::POST, &sb(&name, &format!("/commands/{}/kill", pct(&id, false))), body.as_ref()).await?;
            Ok(0)
        }
        Cmd::Logs { name, id, tail, no_follow } => logs(&c, &name, id, tail, no_follow, json_out).await,
        Cmd::Console { name, tail } => {
            let mut path = sb(&name, "/console");
            if let Some(t) = tail {
                path.push_str(&format!("?tail_bytes={t}"));
            }
            let resp = c.open(Method::GET, &path, None).await?;
            Ok(console_out(resp, json_out).await)
        }
        Cmd::Run(r) => run_command(&c, &r, json_out).await,
        Cmd::Cp { from, to } => copy(&c, from, to, json_out).await,
        Cmd::Forward { name, target, listen } => {
            forward::run(c, &name, &target, &listen).await?;
            Ok(0)
        }
        Cmd::Shell(r) => Ok(shell::run(&c, &r).await),
        Cmd::Capabilities | Cmd::CapabilitiesImport { .. } | Cmd::CapabilitiesReview { .. } => unreachable!("run's first lines take them"),
    }
}

/// `--for` with no name it limits: `grants` with neither `--add` nor `--grant`, `new`, `resume` and
/// `up` with no `--grant` (proposal 0016, `R-101`).
fn for_without_name(cmd: &Cmd) -> bool {
    match cmd {
        Cmd::Grants { sel, for_ms, .. } => for_ms.is_some() && !matches!(sel, GrantSel::Grants(_)),
        Cmd::GrantsEdit { add, for_ms, .. } => for_ms.is_some() && add.is_empty(),
        Cmd::New(n) => n.for_ms.is_some() && !matches!(n.grants, Some(GrantSel::Grants(_))),
        Cmd::Import(i) => i.for_ms.is_some() && !matches!(i.grants, Some(GrantSel::Grants(_))),
        Cmd::Resume { grants, for_ms, .. } => for_ms.is_some() && !matches!(grants, Some(GrantSel::Grants(_))),
        Cmd::Up { grant, for_ms, .. } => for_ms.is_some() && grant.is_empty(),
        _ => false,
    }
}

/// The `grants` list of a request, with the limits it sends (proposal 0016, `R-101`). Only a request
/// with a `grants` list has any: a name of `for_names` gets `--for` (`for_ms`), and each other name
/// the object read (`until`) has a limit for is sent that `until` back exactly as read, so its end
/// stays as the host has it (no clock here; one already passed is the host's to refuse). The
/// broker replaces every limit a list writes out, so a limit left out here is gone.
fn limit_grants(body: &mut Value, until: &Value, for_names: &[String], for_ms: Option<u64>) {
    let Some(names) = body.get("grants").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>()) else {
        return;
    };
    let mut durations = Map::new();
    let mut ends = Map::new();
    for name in names {
        match for_ms {
            Some(ms) if for_names.contains(&name) => {
                durations.insert(name, json!(ms));
            }
            _ => {
                if let Some(t) = until.get(&name).filter(|t| t.is_string()) {
                    ends.insert(name, t.clone());
                }
            }
        }
    }
    if !durations.is_empty() {
        body["for_ms"] = Value::Object(durations);
    }
    if !ends.is_empty() {
        body["until"] = Value::Object(ends);
    }
}

/// The first name a command line asks for two ways: `--add X --remove X` on `grants`, or
/// `--hold X --grant X` on `up`, `new` and `resume` (proposal 0016, `R-107`).
fn two_ways(cmd: &Cmd) -> Option<String> {
    let esc = hostside_client::display::escape_display;
    let (hold, sel) = match cmd {
        Cmd::GrantsEdit { add, remove, .. } => {
            return add.iter().find(|n| remove.contains(n)).map(|n| format!("--add {0} and --remove {0}: one or the other", esc(n)));
        }
        Cmd::Up { grant, hold, .. } => {
            return hold.iter().find(|h| grant.contains(h)).map(|n| format!("--hold {0} and --grant {0}: one or the other", esc(n)));
        }
        Cmd::New(n) => (&n.own.hold, n.grants.as_ref()),
        Cmd::Resume { grants, own, .. } => (&own.hold, grants.as_ref()),
        _ => return None,
    };
    let Some(GrantSel::Grants(grant)) = sel else { return None };
    hold.iter().find(|h| grant.contains(h)).map(|n| format!("--hold {0} and --grant {0}: one or the other", esc(n)))
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default()
}

/// A grant set's names, from the client's status: the host's alone (`R-90`).
fn set_names(st: &Value, set: &str) -> Result<Vec<String>, Error> {
    match st.get("grant_sets").and_then(|g| g.get(set)) {
        Some(names) => Ok(strings(Some(names))),
        None => Err(Error::other(format!("the grant set {} is not configured for this client (hostside status lists them)", hostside_client::display::escape_display(set)))),
    }
}

/// Remembers a pending approval once the host has accepted a call carrying its list (HS-199).
/// Failure does not fail the start (the sandbox exists): one warning line on stderr.
fn remember_approval(pending: Option<own::PendingApproval>) {
    if let Some(p) = pending {
        if let Err(e) = p.remember() {
            say(&format!("hostside: warning: approval was not remembered: {e}"));
        }
    }
}

/// The names a build's sandbox is made with (proposal 0016, `R-105`), and with `sandbox` (for
/// `up`) the recipe's `[sandbox]` lists approved with them, once.
struct BuildSupply<'a> {
    /// The checkout whose lists these are (`R-100`).
    whose: supply::Whose,
    /// The host the approval is for: the command's one socket path ([`socket`]).
    host: Option<std::path::PathBuf>,
    trust: Option<&'a str>,
    allow_open: bool,
    /// `up`'s: the environment its sandbox is made from. Its sandbox's list is approved with the
    /// build's, for this run's create only (item 11): the checkout's line alone is remembered.
    sandbox: Option<String>,
    /// The digests approved here, for the sandbox's create after the build.
    approved: std::cell::RefCell<Vec<String>>,
    /// The checkout's approval, waiting for the first create that carries its list to succeed.
    pending: std::cell::RefCell<Option<own::PendingApproval>>,
    /// Whether the build's create carries the caller's own capabilities (so the build's create
    /// succeeding accepts and remembers `pending`).
    build_carries_own: std::cell::Cell<bool>,
    /// Whether the hook was called: a build skipped as unchanged makes no sandbox.
    called: std::cell::Cell<bool>,
    /// `up`'s `--grant` and `--hold`, for the sandbox: printed and judged with its lists,
    /// before the build.
    grant: &'a [String],
    hold: &'a [String],
    /// The hook's refusal was a usage error (exit 2), not the build's refusal.
    usage: std::cell::Cell<bool>,
}

impl<'a> BuildSupply<'a> {
    fn new(whose: supply::Whose, host: Option<std::path::PathBuf>, trust: Option<&'a str>, allow_open: bool, sandbox: Option<String>) -> Self {
        BuildSupply {
            whose,
            host,
            trust,
            allow_open,
            sandbox,
            approved: Default::default(),
            pending: Default::default(),
            build_carries_own: Default::default(),
            called: Default::default(),
            grant: &[],
            hold: &[],
            usage: Default::default(),
        }
    }
}

/// The checkout `dir` is in, as `environment build`'s approval names it (`R-100`): its top
/// directory, canonical; `dir` itself, canonical, outside a git checkout.
fn checkout_of(dir: &std::path::Path) -> std::path::PathBuf {
    let top = hostside_client::recipe::checkout_top(dir).unwrap_or_else(|_| dir.to_path_buf());
    std::fs::canonicalize(&top).unwrap_or(top)
}

/// The build's create's fields for its names: the recipe's top-level `grants` looked up
/// (`R-95`), missing ones refused, the list printed and approved where it draws on the caller's
/// own file (`R-100`), and then `grants` written out and the build's own part. Nothing of the
/// caller's is sent before the approval. With `unchanged` (a build skipped as unchanged) nothing
/// is built or sent: `up`'s lists are judged and approved all the same, for its sandbox's create
/// (finding S3-2), and `environment build`'s `--trust` is judged (S3-10); no key is read.
fn supply_build(r: &hostside_client::recipe::Recipe, st: &Value, s: &BuildSupply, unchanged: bool) -> Result<Map<String, Value>, String> {
    use supply::{Ask, Role, Target, Whose};
    if unchanged && s.sandbox.is_none() && s.trust.is_none() {
        return Ok(Map::new());
    }
    s.called.set(true);
    let line = |n: &str| r.describe.get(n).map(String::as_str);
    let usage = |l: String| {
        s.usage.set(true);
        l
    };
    let mut asks: Vec<Ask> = r.grants.iter().flatten().map(|n| Ask::new(Target::Build, Role::Needed, n, line(n))).collect();
    if s.sandbox.is_some() {
        asks.extend(r.sandbox.grants.iter().flatten().map(|n| Ask::new(Target::Sandbox, Role::Needed, n, line(n))));
        asks.extend(r.sandbox.wants.iter().flatten().map(|n| Ask::new(Target::Sandbox, Role::Wanted, n, line(n))));
        // `up`'s own word for its sandbox, judged here so that nothing is built for a start
        // its flags refuse (`R-107`).
        let listed: Vec<String> = r.sandbox.grants.iter().flatten().chain(r.sandbox.wants.iter().flatten()).cloned().collect();
        if let Some(l) = supply::hold_conflict(s.hold, &listed, s.grant, "the recipe") {
            return Err(usage(l));
        }
        asks.extend(s.grant.iter().map(|n| Ask::new(Target::Sandbox, Role::Grant, n, None)));
        asks.extend(s.hold.iter().map(|n| Ask::new(Target::Sandbox, Role::Hold, n, None)));
    }
    let mut plan = supply::lookup(asks, st)?;
    plan.whose = s.whose.clone();
    if let Some(l) = plan.conflict().or_else(|| plan.missing("the recipe")) {
        return Err(l);
    }
    plan.host = s.host.clone();
    let env = s.sandbox.as_ref().map(|e| Whose::Environment(e.clone()));
    let targets = if env.is_some() { vec![Target::Build, Target::Sandbox] } else { vec![Target::Build] };
    // One yes approves one project (item 11): the checkout's list alone is remembered, once the
    // first create carrying it succeeds (HS-199).
    s.build_carries_own.set(false);
    let heading = "the recipe's names, and who supplies each:";
    let res = if unchanged && s.trust.is_none() && plan.asks_approval() && !plan.asks_approval_for(Target::Sandbox) {
        // Only the build's list draws on the caller's file, and an environment that is already
        // built sends no build: no call would carry the list, so there is nothing to ask, and
        // an answer could never be remembered (`up` would ask at every start).
        eprint!("{}", plan.print(heading)?);
        supply::Approved { digest: None, pending: None }
    } else {
        plan.approve(heading, &targets, s.trust, &[]).map_err(|l| if l == supply::NOTHING_TO_TRUST { usage(l) } else { l })?
    };
    let mut approved = s.approved.borrow_mut();
    approved.extend(res.digest);
    // The sandbox's list was printed here (and approved, where it asks): this run's create, as
    // the environment's list, does neither again. Held in memory for this run only; a later
    // start from the environment asks for its own approval.
    if let Some(e) = &env {
        approved.push(plan.digest_for(&[Target::Sandbox], e)?);
    }
    drop(approved);
    *s.pending.borrow_mut() = res.pending;
    if unchanged {
        return Ok(Map::new());
    }
    let mut fields = Map::new();
    if r.grants.is_some() {
        fields.insert("grants".into(), json!(plan.granted(&[Target::Build])));
    }
    if let Some(part) = plan.part(&[Target::Build], s.allow_open)? {
        s.build_carries_own.set(true);
        fields.insert("own".into(), part);
    }
    Ok(fields)
}

/// A create's names (proposal 0016, `R-95`, `R-100`, `R-106`, `R-107`): its environment's
/// needed and wanted names, the caller's `--grant`, `--grant-set` and `--hold`, each looked up
/// and printed with its supplier, approved where an environment's list draws on the caller's
/// own file, and then the create's `grants` written out with its own part. `None` where the
/// create names no list and nothing of the caller's: its body is as it was. `up_approved` is
/// `up`'s: the digests its own yes approved at the build; its create takes only those (item 11),
/// and where what it would send no longer matches one, sends nothing and asks nothing.
/// `up`'s create, when what it would send is not what its yes approved.
const UP_LIST_CHANGED: &str = "the sandbox's list changed during the build (your capabilities file or the environment's stored list); nothing was sent; run hostside up again";

async fn supply_create(c: &Client, n: &New, up_approved: Option<&[String]>, up_pending: Option<own::PendingApproval>) -> Result<(Option<Map<String, Value>>, Option<own::PendingApproval>), Error> {
    use supply::{Ask, Role, Supplier, Target};
    let esc = hostside_client::display::escape_display;
    let hold = &n.own.hold;
    let grant: Vec<String> = match &n.grants {
        Some(GrantSel::Grants(g)) => g.clone(),
        _ => Vec::new(),
    };
    let env = match &n.source {
        Some(Source::Environment(e)) => Some(e.clone()),
        _ => None,
    };
    let (mut needed, mut wanted, mut describe, mut env_set, mut has_list) = (Vec::new(), Vec::new(), Map::new(), None, false);
    if let Some(e) = &env {
        let (v, _) = c.json(Method::GET, &env_path(e), None).await?;
        let d = &v["sandbox"];
        has_list = d.get("grants").is_some() || d.get("wants").is_some();
        needed = strings(d.get("grants"));
        wanted = strings(d.get("wants"));
        describe = d.get("describe").and_then(Value::as_object).cloned().unwrap_or_default();
        env_set = d.get("grant_set").and_then(Value::as_str).map(String::from);
    }
    // `up`'s create never takes the ordinary approval (items 11, 13): one yes, the checkout's,
    // approved the sandbox's list as printed at the build. The environment's stored list, looked
    // up now, must be that list exactly (by its digest, whatever supplies it, none included);
    // one changed since (the caller's file, the stored list, gone or not) is not sent, and
    // nothing is remembered for the environment.
    if let Some(ok) = up_approved {
        let st = c.json(Method::GET, "/v1/status", None).await?.0;
        let line = |name: &str| describe.get(name).and_then(Value::as_str).map(String::from);
        let asks: Vec<Ask> = needed.iter().map(|g| Ask::new(Target::Sandbox, Role::Needed, g, line(g).as_deref())).chain(wanted.iter().map(|g| Ask::new(Target::Sandbox, Role::Wanted, g, line(g).as_deref()))).collect();
        let mut listed = supply::lookup(asks, &st).map_err(Error::other)?;
        listed.whose = env.clone().map_or(supply::Whose::Nobody, supply::Whose::Environment);
        listed.host = Some(c.sock.clone());
        if env.is_none() || !ok.contains(&listed.digest(&[Target::Sandbox]).map_err(Error::other)?) {
            return Err(Error::other(UP_LIST_CHANGED));
        }
    }
    if !has_list && hold.is_empty() && grant.is_empty() {
        if n.own.trust.is_some() {
            return Err(Error::Usage(supply::NOTHING_TO_TRUST.into()));
        }
        return Ok((None, None));
    }
    let whose = env.as_deref().map(|e| format!("the environment {}", esc(e))).unwrap_or_else(|| "this start".into());
    let listed: Vec<String> = needed.iter().chain(&wanted).cloned().collect();
    if let Some(line) = supply::hold_conflict(hold, &listed, &grant, &whose) {
        return Err(Error::Usage(line));
    }
    if matches!(n.grants, Some(GrantSel::None)) && !needed.is_empty() {
        return Err(Error::Usage(format!("--no-grants: {whose} needs {}; a needed name is not left out (--no-grants leaves out the wanted ones)", needed.iter().map(|n| esc(n)).collect::<Vec<_>>().join(", "))));
    }
    let st = c.json(Method::GET, "/v1/status", None).await?.0;
    let line = |name: &str| describe.get(name).and_then(Value::as_str).map(String::from);
    let mut asks: Vec<Ask> = needed.iter().map(|g| Ask::new(Target::Sandbox, Role::Needed, g, line(g).as_deref())).collect();
    if !matches!(n.grants, Some(GrantSel::None)) {
        asks.extend(wanted.iter().map(|g| Ask::new(Target::Sandbox, Role::Wanted, g, line(g).as_deref())));
    }
    // A grant set selects the host's capabilities alone (`R-90`): the environment's (when the
    // create names none) as its needed names, --grant-set's as the caller's word.
    match (&n.grants, &env_set) {
        (Some(GrantSel::Set(set)), _) => asks.extend(set_names(&st, set)?.iter().map(|g| Ask::new(Target::Sandbox, Role::GrantSet, g, None).only(Supplier::Host))),
        (None, Some(set)) if !has_list => asks.extend(set_names(&st, set)?.iter().map(|g| Ask::new(Target::Sandbox, Role::Needed, g, None).only(Supplier::Host))),
        _ => {}
    }
    asks.extend(grant.iter().map(|g| Ask::new(Target::Sandbox, Role::Grant, g, None)));
    asks.extend(hold.iter().map(|g| Ask::new(Target::Sandbox, Role::Hold, g, None)));
    let mut plan = supply::lookup(asks, &st).map_err(Error::other)?;
    plan.whose = env.clone().map_or(supply::Whose::Nobody, supply::Whose::Environment);
    plan.host = Some(c.sock.clone());
    if let Some(l) = plan.conflict().or_else(|| plan.missing(&whose)) {
        return Err(Error::other(l));
    }
    let heading = format!("{whose}'s names, and who supplies each:");
    // `up`'s list was checked above: it is approved as it stands (the caller's own `--grant` and
    // `--hold`, and a grant set's host names, are no part of an approval), so nothing is printed,
    // asked or remembered here.
    let up_ok = match up_approved {
        Some(_) => vec![plan.digest(&[Target::Sandbox]).map_err(Error::other)?],
        None => Vec::new(),
    };
    let trust = if up_approved.is_some() { None } else { n.own.trust.as_deref() };
    let res = plan.approve(&heading, &[Target::Sandbox], trust, &up_ok).map_err(supply::approval_error)?;
    let pending = if up_approved.is_some() {
        plan.asks_approval().then_some(up_pending).flatten()
    } else {
        res.pending
    };
    let part = plan.part(&[Target::Sandbox], n.own.allow_open_key_file).map_err(Error::other)?;
    if !has_list && part.is_none() {
        return Ok((None, None));
    }
    let mut fields = Map::new();
    // The needed names, `--grant`'s and a set's in `grants`; the wanted names someone supplies
    // in `wants` (HS-216), and no `wants` key when there is none to send. An unsupplied wanted
    // name is not sent: the list printed above already says `nobody supplies it: starting
    // without`.
    let wants = plan.wanted(&[Target::Sandbox]);
    let granted: Vec<String> = plan.granted(&[Target::Sandbox]).into_iter().filter(|g| !wants.contains(g)).collect();
    fields.insert("grants".into(), json!(granted));
    if !wants.is_empty() {
        fields.insert("wants".into(), json!(wants));
    }
    if let Some(p) = part {
        fields.insert("own".into(), p);
    }
    Ok((Some(fields), pending))
}

/// A resume's names (proposal 0016, `R-108`): a stopped sandbox's stored names, each with the
/// supplier it had (a client's looked up in the caller's own file alone, a host's on the menu
/// alone), and the caller's `--grant` and `--hold` added to them; `--grant-set` and
/// `--no-grants` replace them. Approved as a list where a stored name comes from the caller's
/// own file. `None` where nothing of the caller's is sent and no name added: the body is as it
/// was. A running sandbox boots nothing and takes no own part.
async fn supply_resume(c: &Client, name: &str, sel: Option<&GrantSel>, own: &args::OwnArgs) -> Result<(Option<Map<String, Value>>, Value, Option<own::PendingApproval>), Error> {
    use supply::{Ask, Role, Supplier, Target};
    let (v, _) = c.json(Method::GET, &sb(name, ""), None).await?;
    // The sandbox as it is, for the carrying of its limits (`limit_grants`).
    let until = v.clone();
    if v.get("status").and_then(Value::as_str) == Some("running") {
        if !own.hold.is_empty() {
            return Err(Error::Usage(format!("--hold: {name} is running, and a resume of a running sandbox sends nothing of yours")));
        }
        // `--grant` of a name the sandbox does not hold: the caller's own file is looked in
        // first (`R-95`), and what it supplies cannot be sent to a running sandbox.
        if let Some(GrantSel::Grants(g)) = sel {
            let held = strings(v.get("own"));
            if let Some((file, path)) = own::load_caller().map_err(Error::other)? {
                if let Some(n) = g.iter().find(|n| !held.contains(n) && file.has(n)) {
                    return Err(Error::Usage(format!(
                        "--grant {}: your capabilities file ({}) has it, {name} is running and does not hold it, and a resume of a running sandbox sends nothing of yours; stop it and resume it to send it",
                        hostside_client::display::escape_display(n),
                        own::escaped_path(&path)
                    )));
                }
            }
        }
        if own.trust.is_some() {
            return Err(Error::Usage(supply::NOTHING_TO_TRUST.into()));
        }
        return Ok((None, until, None));
    }
    let grant: Vec<String> = match sel {
        Some(GrantSel::Grants(g)) => g.clone(),
        _ => Vec::new(),
    };
    let (stored, mine) = (strings(v.get("grants")), strings(v.get("own")));
    // `--grant-set` and `--no-grants` replace the stored names: a `--hold` of one is no
    // contradiction there.
    let kept: &[String] = if matches!(sel, Some(GrantSel::Set(_)) | Some(GrantSel::None)) { &[] } else { &stored };
    if let Some(line) = supply::hold_conflict(&own.hold, kept, &grant, name) {
        return Err(Error::Usage(line));
    }
    let describe = v.get("describe").and_then(Value::as_object).cloned().unwrap_or_default();
    let line = |n: &str| describe.get(n).and_then(Value::as_str).map(String::from);
    let mut asks = Vec::new();
    match sel {
        Some(GrantSel::Set(_)) | Some(GrantSel::None) => {}
        _ => {
            for g in &stored {
                let from = if mine.contains(g) { Supplier::Mine } else { Supplier::Host };
                asks.push(Ask::new(Target::Resume, Role::Needed, g, line(g).as_deref()).only(from));
            }
            for h in mine.iter().filter(|h| !stored.contains(h)) {
                asks.push(Ask::new(Target::Resume, Role::Held, h, line(h).as_deref()).only(Supplier::Mine));
            }
        }
    }
    let st = c.json(Method::GET, "/v1/status", None).await?.0;
    if let Some(GrantSel::Set(set)) = sel {
        asks.extend(set_names(&st, set)?.iter().map(|g| Ask::new(Target::Resume, Role::GrantSet, g, None).only(Supplier::Host)));
    }
    asks.extend(grant.iter().map(|g| Ask::new(Target::Resume, Role::Grant, g, None)));
    asks.extend(own.hold.iter().map(|g| Ask::new(Target::Resume, Role::Hold, g, None)));
    let heading = format!("the sandbox {}'s names, and who supplies each:", hostside_client::display::escape_display(name));
    // Only what a stopped sandbox's client names, or the caller's flags, need: a resume of
    // nothing but the host's stored names reads no file, and prints its list all the same
    // (`R-95`: one rule for every start).
    if mine.is_empty() && grant.is_empty() && own.hold.is_empty() {
        if own.trust.is_some() {
            return Err(Error::Usage(supply::NOTHING_TO_TRUST.into()));
        }
        supply::menu_only(asks, &st).map_err(Error::other)?.approve(&heading, &[Target::Resume], None, &[]).map_err(supply::approval_error)?;
        return Ok((None, until, None));
    }
    let mut plan = supply::lookup(asks, &st).map_err(Error::other)?;
    plan.whose = supply::Whose::Sandbox(name.to_string());
    plan.host = Some(c.sock.clone());
    if let Some(l) = plan.conflict().or_else(|| plan.missing(name)) {
        return Err(Error::other(l));
    }
    for d in plan.dropped() {
        eprintln!("hostside: {name} held {} from your capabilities file, which no longer has it: it is not sent", hostside_client::display::escape_display(&d));
    }
    let res = plan.approve(&heading, &[Target::Resume], own.trust.as_deref(), &[]).map_err(supply::approval_error)?;
    let part = plan.part(&[Target::Resume], own.allow_open_key_file).map_err(Error::other)?;
    if part.is_none() && grant.is_empty() {
        return Ok((None, until, None));
    }
    let mut fields = Map::new();
    fields.insert("grants".into(), json!(plan.granted(&[Target::Resume])));
    if let Some(p) = part {
        fields.insert("own".into(), p);
    }
    Ok((Some(fields), until, res.pending))
}

/// One `starting without` line (HS-216): the name and the broker's reason, each escaped.
fn left_out_line(name: &str, reason: &str) -> String {
    let esc = hostside_client::display::escape_display;
    format!("starting without {}: {}", esc(name), esc(reason))
}

/// `new`: the create, and what is said of it. Returns the sandbox as the broker answered it. With
/// `up` none, the name is printed on stdout; for `up`, which prints it last, one line on stderr
/// says the sandbox was made, and the name is the caller's to print.
async fn new_sandbox(c: &Client, n: New, json_out: bool, up: Option<UpCreate<'_>>) -> Result<Value, Error> {
    let mut n = n;
    let name_on_stdout = up.is_none();
    let (up_approved, up_pending, unanswered) = match up {
        Some(u) => (Some(u.approved), u.pending, Some(u.unanswered)),
        None => (None, None, None),
    };
    let (supplied, pending) = supply_create(c, &n, up_approved, up_pending).await?;
    let (env_has_keep_default, env_default_keeps) = if n.keep.is_none() && !n.no_keep {
        if let Some(Source::Environment(name)) = &n.source {
            let (env, _) = c.json(Method::GET, &env_path(name), None).await?;
            let sandbox = env.get("sandbox").and_then(Value::as_object);
            (
                sandbox.is_some_and(|s| s.contains_key("persistent") || s.contains_key("snapshot_expiry_ms")),
                sandbox.is_some_and(|s| s.get("persistent").and_then(Value::as_bool) == Some(true) || s.contains_key("snapshot_expiry_ms")),
            )
        } else { (false, false) }
    } else { (true, true) };
    let mut default_not_allowed = false;
    let mut env_throwaway = !n.env.is_empty() && n.keep.is_none() && !n.no_keep && !env_default_keeps;
    if n.keep.is_none() && !n.no_keep && !env_has_keep_default {
        if !n.env.is_empty() {
            n.no_keep = true;
            env_throwaway = true;
        } else {
            let (status, _) = c.json(Method::GET, "/v1/status", None).await?;
            if status.pointer("/caps/persistent_allowed").and_then(Value::as_bool) == Some(true) {
                n.keep = Some(86_400_000);
            } else {
                n.no_keep = true;
                default_not_allowed = true;
            }
        }
    }
    let mut body = create_body(&n);
    if let (Some(fields), Some(o)) = (supplied, body.as_object_mut()) {
        o.remove("grant_set");
        o.extend(fields);
    }
    // A create's names are its `--grant` names alone; none has a limit of the sandbox's to carry.
    let stated = match &n.grants {
        Some(GrantSel::Grants(g)) => g.clone(),
        _ => Vec::new(),
    };
    limit_grants(&mut body, &Value::Null, &stated, n.for_ms);
    let answer = wait_for_room(n.wait_ms, || eprintln!("hostside: {WAITING_FOR_ROOM}"), c.json(Method::POST, "/v1/sandboxes", Some(&body))).await;
    let (v, bytes) = answer.inspect_err(|e| {
        if e.may_have_been_done() {
            say(CREATE_UNANSWERED);
            if let Some(u) = unanswered {
                u.set(true);
            }
        }
    })?;
    remember_approval(pending);
    if json_out {
        raw(&bytes);
    } else {
        let name = v.get("name").and_then(Value::as_str).unwrap_or("");
        if name_on_stdout {
            out(&format!("{name}\n"));
        }
        // A wanted name the broker left out: one line each (HS-216), both words escaped; the
        // broker's answer itself carries the list, and `--json` prints it as it is.
        for entry in v.get("left_out").and_then(Value::as_array).map(|a| a.as_slice()).unwrap_or_default() {
            let gone = entry.get("name").and_then(Value::as_str).unwrap_or_default();
            let why = entry.get("reason").and_then(Value::as_str).unwrap_or_default();
            eprintln!("hostside: {}", left_out_line(gone, why));
        }
        let kept = v.get("persistent").and_then(Value::as_bool).unwrap_or(false);
        let keep_line = if kept {
            match v.get("snapshot_expiry_ms").and_then(Value::as_u64) {
                Some(0) | None => "kept; workspace has no expiry after it stops".to_string(),
                Some(ms) => format!("kept; workspace expires {} after it stops", units::fmt_ms(ms)),
            }
        } else { "not kept; deleted when it stops (an idle stop can come before the session ends)".into() };
        let end_line = v.get("expires_at").and_then(Value::as_str)
            .map(show::session_ends)
            .unwrap_or_else(|| "session end is not in the broker's answer".into());
        let keep_line = if default_not_allowed {
            "this client may not keep sandboxes, so it is not kept: deleted when it stops (an idle stop can come before the session ends)".to_string()
        } else if env_throwaway {
            "not kept (--env is refused on kept sandboxes): deleted when it stops (an idle stop can come before the session ends)".to_string()
        } else { keep_line };
        eprintln!("sandbox {}  made  ·  {}  ·  {}", hostside_client::display::escape_display(name), end_line, keep_line);
    }
    Ok(v)
}

/// What `up` gives its create: the names its build's approval covers, that approval while it is not
/// yet remembered, and where a create that was sent and not answered is noted.
struct UpCreate<'a> {
    approved: &'a [String],
    pending: Option<own::PendingApproval>,
    unanswered: &'a std::cell::Cell<bool>,
}

/// `environment build --dry-run`: the recipe read and its `include` resolved, as a build does
/// before it asks the broker anything; the digest and the files are printed, nothing is sent.
fn dry_run(name: &str, dir: &std::path::Path, source: Option<&std::path::Path>, json_out: bool) -> i32 {
    use hostside_client::{build::{Failed, Outcome, Step}, recipe};
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    match recipe::read_cancellable(dir, name, source.map(recipe::Source::Given), &cancel) {
        Some(Ok((_, packed))) => {
            let digest = recipe::hex(&packed.digest);
            if json_out {
                raw(json!({"recipe": digest, "included": packed.included}).to_string().as_bytes());
            } else {
                out(&format!("{digest}\n"));
                // The files `include` brought, by their own bytes (`included` is JSON's, and has
                // lost any that are not UTF-8): a recipe with `include` has no `deps` of its own.
                if !packed.included.is_empty() {
                    for e in packed.entries.iter().filter(|e| e.kind == b'f' && e.path.starts_with(b"deps/")) {
                        let path = std::path::Path::new(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&e.path));
                        out(&format!("{}\n", hostside_client::display::escaped_path(path)));
                    }
                }
            }
            0
        }
        r => {
            let lines = r.and_then(Result::err).unwrap_or_default();
            for l in &lines {
                eprintln!("hostside: {l}");
            }
            if json_out {
                let mut f = Failed::start();
                f.outcome = Outcome::Recipe;
                f.step = Step::Recipe;
                f.lines = lines;
                raw(f.to_json().to_string().as_bytes());
            }
            Outcome::Recipe.exit() as i32
        }
    }
}

/// Resolves at the first Ctrl-C, SIGTERM or SIGHUP; never when they cannot be listened to.
async fn any_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), signal(SignalKind::hangup())) {
        (Ok(mut a), Ok(mut b), Ok(mut c)) => tokio::select! { _ = a.recv() => {}, _ = b.recv() => {}, _ = c.recv() => {} },
        _ => std::future::pending().await,
    }
}

/// A git command in `top`, its stdout trimmed of the final newline; `None` when it failed.
fn git_in(top: &std::path::Path, args: &[&str]) -> Option<String> {
    let mut o = std::process::Command::new("git");
    o.arg("-C").arg(top).args(args).stdin(std::process::Stdio::null());
    // None of the caller's `GIT_*` variables: the checkout is the one `checkout_top` found.
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            o.env_remove(&k);
        }
    }
    let o = o.output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim_end_matches('\n').to_string())
}

/// A branch's name as a task: lowercase, each run of anything but a-z and 0-9 one hyphen, no
/// hyphen at either end, cut at 64. `None` when nothing is left.
fn task_of_branch(branch: &str) -> Option<String> {
    let mut t = String::new();
    for c in branch.chars() {
        if c.is_ascii_alphanumeric() {
            t.push(c.to_ascii_lowercase());
        } else if !t.ends_with('-') {
            t.push('-');
        }
    }
    t.truncate(64);
    let t = t.trim_matches('-');
    (!t.is_empty()).then(|| t.to_string())
}

/// What `up` says when `n` paths of the checkout differ from the commit it pushed (the build,
/// which ran before, read the recipe and the included files as they are on disk).
fn not_sent_line(n: usize) -> String {
    if n == 1 {
        "1 path differs from the commit; the sandbox has the commit, without it".into()
    } else {
        format!("{n} paths differ from the commit; the sandbox has the commit, without them")
    }
}

/// What `up`'s steps answered, as it goes: `--json`'s object (docs/cli.md, `up`).
#[derive(Default)]
struct UpTold {
    /// The step it is in, as the object names it.
    step: UpStep,
    environment: Option<Value>,
    sandbox: Option<Value>,
    push: Option<Value>,
    /// The create was sent and not answered: a sandbox may have been made.
    create_unanswered: bool,
    /// A usage error found by the build: exit 2 and no object, as any.
    usage: bool,
}

#[derive(Default, Clone, Copy)]
enum UpStep {
    #[default]
    Checkout,
    Environment,
    Sandbox,
    Push,
    /// After the push: what the checkout has that was not sent.
    Status,
}

impl UpStep {
    fn word(self) -> &'static str {
        match self {
            UpStep::Checkout => "checkout",
            UpStep::Environment => "environment",
            UpStep::Sandbox => "sandbox",
            UpStep::Push => "push",
            UpStep::Status => "status",
        }
    }
}

/// The broker's refusal as it came, which is what a step's own command prints for it; `None` for an
/// error with no answer.
fn refusal_of(e: &Error) -> Option<Value> {
    match e {
        Error::Broker { raw, .. } => serde_json::from_slice(raw).ok(),
        _ => None,
    }
}

/// The end of `up --json`: its one object on stdout, on success and on a failure alike. A usage
/// error has none. An error that ended it is said on stderr here, so that its answer is not
/// printed as a second document.
fn up_json(r: Result<i32, Error>, mut told: UpTold) -> Result<i32, Error> {
    use hostside_client::build::Outcome;
    let code = match r {
        Err(e @ Error::Usage(_)) => return Err(e),
        Ok(code) if told.usage => return Ok(code),
        Ok(code) => code,
        Err(e) => {
            // The create's: the build and the push put their own in.
            if matches!(told.step, UpStep::Sandbox) {
                told.sandbox = refusal_of(&e);
            }
            eprintln!("hostside: {e}");
            EXIT_REFUSED
        }
    };
    let outcome = [Outcome::Refused, Outcome::Recipe, Outcome::Failed, Outcome::Unknown, Outcome::Interrupted].into_iter().find(|o| i32::from(o.exit()) == code);
    let outcome = match outcome {
        _ if code == 0 => "done",
        // `new`'s exit for it is 1, and so is `up`'s; the object says what is not known.
        _ if told.create_unanswered => Outcome::Unknown.word(),
        Some(o) => o.word(),
        None => Outcome::Refused.word(),
    };
    let mut object = json!({"outcome": outcome, "environment": told.environment, "sandbox": told.sandbox, "push": told.push});
    if code != 0 {
        object["step"] = json!(told.step.word());
    }
    raw(object.to_string().as_bytes());
    Ok(code)
}

/// `up`: from a git checkout, build its environment, make a sandbox from it and push the
/// commit in. Each step is the command of that name, by the same code; see `--help`. What the
/// steps answered is put in `told`; with `--json` the caller prints it, and nothing here is
/// on stdout.
#[allow(clippy::too_many_arguments)]
async fn up(g: &Global, chosen: Option<&str>, wait_ms: Option<u64>, task: Option<&str>, keep: Option<u64>, no_keep: bool, trust: Option<&str>, allow_open_key_file: bool, grant: &[String], for_ms: Option<u64>, hold: &[String], told: &mut UpTold) -> Result<i32, Error> {
    use hostside_client::recipe;
    // 1. The checkout, and its recipe.
    let here = std::env::current_dir().map_err(|e| Error::other(format!("the current directory: {e}")))?;
    let top = match recipe::checkout_top(&here) {
        Ok(t) => t,
        Err(why) => {
            let why = match why.strip_suffix("is not in a git checkout") {
                Some(head) => format!("{head}is not in a git checkout; hostside up is run inside one"),
                None => why,
            };
            // The checkout's own words in the line are escaped where it was built.
            eprintln!("hostside: {why}");
            return Ok(2);
        }
    };
    let env_dir = top.join(".hostside").join("env");
    // The recipe directory is the checkout's own: read through directories opened without
    // following a link, so that neither `.hostside`, `.hostside/env`, its `recipe.toml` nor
    // `.hostside/capabilities.toml` leads elsewhere (another project's, read as this one's).
    let found = match recipe::checkout_recipe(&top) {
        Ok(f) => f,
        Err(recipe::NoRecipe::Missing) => {
            eprintln!(
                "hostside: no .hostside/env/recipe.toml in {}; the smallest has setup = \"setup.sh\" and profile = \"...\" (name = \"...\" when the directory's name is not one): hostside environment build --eli5 explains them",
                own::escaped_path(&top)
            );
            return Ok(2);
        }
        Err(recipe::NoRecipe::Line(line)) => {
            // The line names the checkout's own paths, escaped where it was built.
            eprintln!("hostside: {line}");
            return Ok(2);
        }
    };
    // A start reads no capabilities file from a checkout (proposal 0016, `R-95`): say so where
    // one is, as `up` read it before.
    if found.capabilities_file {
        eprintln!("hostside: .hostside/capabilities.toml is not read: a start takes capabilities from your own file and the host's menu; hostside capabilities review FILE and import FILE are for a file like it");
    }
    // 2. The environment's name.
    let name = match found.name {
        Some(n) => n,
        None => {
            let dir = top.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if recipe::is_environment_name(&dir) {
                dir
            } else {
                eprintln!("hostside: the checkout's directory name \"{}\" is not an environment's name (1 to 40 of a-z, 0-9 and -); add name = \"...\" to .hostside/env/recipe.toml", top.file_name().map(|n| own::escaped_path(std::path::Path::new(n))).unwrap_or_default());
                return Ok(2);
            }
        }
    };
    let branch = git_in(&top, &["symbolic-ref", "--short", "-q", "HEAD"]).filter(|b| !b.is_empty());
    // The push needs a commit at `HEAD`: asked as the push asks it, before anything is made
    // (HS-301). Only git's "none" (exit 1) refuses; any other failure is left to the push.
    let head = hostside_client::git::local::run(&top, ["rev-parse", "--verify", "-q", "HEAD^{commit}"]);
    if head.is_err_and(|e| e.code == Some(1)) {
        eprintln!("hostside: HEAD in {} has no commit yet, so there is nothing to push; make a first commit on this branch, then run hostside up again", own::escaped_path(&top));
        return Ok(2);
    }
    // The rest of what the push asks of its refspec, by its own functions and in its own words
    // (HS-303). A failure of git itself (`GitError`'s line, `git ...`) is left to the push.
    let refspec = format!("HEAD:{}", branch.as_deref().unwrap_or("main"));
    if let Ok(repo) = hostside_client::git::local::LocalRepo::discover(&top) {
        use hostside_client::git::refspec::{parse_push, resolve_push};
        let asked = parse_push(&repo, Some(&refspec), false).and_then(|spec| resolve_push(&repo, &spec));
        if let Some(why) = asked.err().filter(|e| !e.starts_with("git ")) {
            eprintln!("hostside: {}", hostside_frame::escape_terminal(&why));
            return Ok(2);
        }
    }
    // 3. The environment.
    told.step = UpStep::Environment;
    let supply = BuildSupply { grant, hold, ..BuildSupply::new(supply::Whose::Checkout(std::fs::canonicalize(&top).unwrap_or_else(|_| top.clone())), approval_host(g), trust, allow_open_key_file, Some(name.clone())) };
    // Not over another project's of the same name (HS-295), where that is known.
    let project = approval_host(g).map(|h| built::Project::new(&top, &h, |args| git_in(&top, args)));
    let replaces = |env: &Value| match project.as_ref().and_then(|p| p.other(env)) {
        Some(other) => Err(other_project_line(&name, &other, replace_command(g, &name, &env_dir))),
        None => Ok(()),
    };
    match build_environment(g, &name, &env_dir, true, wait_ms, Some(recipe::Source::Implicit(&top)), g.json, &supply, Some(&replaces)).await {
        Ok(done) => {
            eprintln!("hostside: environment {}", done.line());
            if let Some(p) = &project {
                p.record(done.environment());
            }
            told.environment = serde_json::from_slice(done.raw()).ok();
        }
        Err(end) => {
            told.usage = end.object.is_none();
            told.environment = end.object;
            return Ok(end.code);
        }
    }
    // 4. The sandbox.
    told.step = UpStep::Sandbox;
    let c = client(g).map_err(Error::other)?;
    let n = New {
        name: chosen.map(String::from),
        task: task.map(String::from).or_else(|| branch.as_deref().and_then(task_of_branch)),
        wait_ms,
        keep,
        no_keep,
        source: Some(Source::Environment(name.clone())),
        grants: (!grant.is_empty()).then(|| GrantSel::Grants(grant.to_vec())),
        for_ms,
        // --trust is the build's list's: the hook judged it (it covered the sandbox's lists too),
        // also for a build skipped as unchanged; the create takes the environment's list as
        // approved.
        own: args::OwnArgs { hold: hold.to_vec(), trust: if supply.called.get() { None } else { trust.map(String::from) }, allow_open_key_file },
        ..New::default()
    };
    let approved = supply.approved.borrow().clone();
    let pending = supply.pending.borrow_mut().take();
    // A signal during the create ends `up` with 130, and says the sandbox may have been made;
    // nothing is deleted. (The build's own listener is gone, so the signal is ours here.)
    let unanswered = std::cell::Cell::new(false);
    let create = UpCreate { approved: &approved, pending, unanswered: &unanswered };
    let made_box = tokio::select! {
        r = new_sandbox(&c, n, false, Some(create)) => {
            told.create_unanswered = unanswered.get();
            r?
        }
        _ = any_signal() => {
            eprintln!("hostside: interrupted; a sandbox may have been made (hostside ls); nothing was deleted");
            return Ok(EXIT_INTERRUPTED);
        }
    };
    let of = |k: &str| made_box.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let (boxn, created_at) = (of("name"), of("created_at"));
    told.sandbox = Some(made_box);
    // Remembered as soon as it exists, so that an `up` cut off from here on is too.
    let host = approval_host(g);
    let made = host.as_deref().map(|h| made::Key::new(&std::fs::canonicalize(&top).unwrap_or_else(|_| top.clone()), h));
    if let Some(m) = &made {
        m.record(&boxn, &created_at);
    }
    // 5. The commit.
    told.step = UpStep::Push;
    let push = GitPush { name: boxn.clone(), dir: top.clone(), refspec: Some(refspec), history: None, force: false };
    let code = match git_push(g, &push, false, Some(&mut told.push)).await {
        Ok(code) => code,
        Err(e) => {
            told.push = refusal_of(&e);
            eprintln!("hostside: {e}");
            EXIT_REFUSED
        }
    };
    if code != 0 {
        let boxn = hostside_client::display::escape_display(&boxn);
        eprintln!("hostside: the push did not end well; {boxn} was made and is left as it is (hostside show {boxn}; hostside rm {boxn} deletes it)");
        return Ok(code);
    }
    told.step = UpStep::Status;
    // 7. What the push did not send. A signal here ends `up` too: the sandbox exists.
    let status = {
        let top = top.clone();
        tokio::task::spawn_blocking(move || git_in(&top, &["status", "--porcelain"]))
    };
    let earlier = async { made.as_ref()?.note(&c, &boxn, &command_of(g)?).await };
    let (status, earlier) = tokio::select! {
        (r, note) = async { tokio::join!(status, earlier) } => (r.ok().flatten(), note),
        _ = any_signal() => {
            let boxn = hostside_client::display::escape_display(&boxn);
            eprintln!("hostside: interrupted; {boxn} was made and is left as it is (hostside show {boxn}); nothing was deleted");
            return Ok(EXIT_INTERRUPTED);
        }
    };
    let differ = status.map_or(0, |s| s.lines().filter(|l| !l.is_empty()).count());
    if differ > 0 {
        eprintln!("hostside: {}", not_sent_line(differ));
    }
    if let Some(line) = earlier {
        eprintln!("hostside: {line}");
    }
    // 6. The name; with --json it is in the object, and no command is suggested.
    if !g.json {
        out(&format!("{boxn}\n"));
        eprintln!("hostside shell {}", hostside_client::display::escape_display(&boxn));
    }
    Ok(0)
}

/// How a printed command begins: a `--sock` that was given is said again, quoted for a shell,
/// so that the command asks the same host. `None` for a path with a control character, or
/// one a terminal does not show as itself: printed safely it would not be the same path. (`HOSTSIDE_SOCK` is the shell's own, and holds.)
fn command_of(g: &Global) -> Option<String> {
    let Some(s) = &g.sock else { return Some("hostside".into()) };
    // A relative path is said whole, so that the command works from another directory too.
    let s = match hostside_client::ssh::Address::parse(s) {
        Some(_) => s.clone(),
        None => std::path::absolute(s).ok()?.into_os_string().into_string().ok()?,
    };
    Some(format!("hostside --sock {}", shell_word(&s)?))
}

/// `s` as one word of a printed command, quoted for a shell where it must be; `None` when it
/// has a character a terminal does not show as itself.
fn shell_word(s: &str) -> Option<String> {
    let unsafe_to_print = |c: char| c.is_control() || (!c.is_ascii() && hostside_frame::escape_terminal(c.encode_utf8(&mut [0; 4])) != c.to_string());
    if s.chars().any(unsafe_to_print) {
        return None;
    }
    let plain = !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "_./:@-".contains(c));
    Some(if plain { s.into() } else { format!("'{}'", s.replace('\'', r"'\''")) })
}

/// The command that builds the environment `name` from `dir` whoever built it before; `None`
/// when it cannot be printed as itself.
fn replace_command(g: &Global, name: &str, dir: &std::path::Path) -> Option<String> {
    Some(format!("{} environment build {name} {}", command_of(g)?, shell_word(dir.to_str()?)?))
}

/// What `up` says when the environment `name` is the project's at `other` (escaped).
fn other_project_line(name: &str, other: &str, replace: Option<String>) -> String {
    // With no command to print, what it does is said.
    let replace = replace.map_or_else(|| " with hostside environment build, given this checkout's .hostside/env".into(), |c| format!(": {c}"));
    format!("the environment {name} was built by another project, {other}: nothing was replaced; give this project's a name of its own (name = \"...\" in .hostside/env/recipe.toml), or replace that one on purpose{replace}")
}

/// The commands whose own failures are 255, since their success is the
/// command's own status.
fn streams(cmd: &Cmd) -> bool {
    matches!(cmd, Cmd::Run(r) if !r.detach) || matches!(cmd, Cmd::Logs { .. } | Cmd::Shell(_))
}

/// A completion script for `shell`, on stdout. A closed pipe (`| head`) ends the writing
/// quietly, as it does for the other output: the generator panics on a failed write, so
/// the errors never reach it.
fn completions(shell: CompletionShell) {
    use clap_complete::Shell as Target;
    let target = match shell {
        CompletionShell::Bash => Target::Bash,
        CompletionShell::Zsh => Target::Zsh,
        CompletionShell::Fish => Target::Fish,
        CompletionShell::Elvish => Target::Elvish,
        CompletionShell::PowerShell => Target::PowerShell,
    };
    let mut cmd = args::command();
    clap_complete::generate(target, &mut cmd, "hostside", &mut Quiet(std::io::stdout().lock()));
}

/// stdout for a writer that must not see an error: the first one ends the writing.
struct Quiet<T>(T);

impl<T: Write> Write for Quiet<T> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.0.write(buf) {
            Ok(n) => Ok(n),
            Err(_) => Ok(buf.len()),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush().or(Ok(()))
    }
}

fn main() {
    let argv: Vec<OsString> = std::env::args_os().collect();
    // The far end of an ssh:// address, run by another hostside: no part of the command line people read.
    if argv.len() == 2 && argv[1] == "dial-stdio" {
        let code = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt.block_on(dial::run(client(&Global::default()))),
            Err(_) => 1,
        };
        std::process::exit(code);
    }
    // A `--eli5` before the command word, or `help CMD`, made into what clap prints as meant.
    let argv = args::normalise(&argv);
    let mut tree = args::command();
    let (g, cmd) = match args::parse(&mut tree, argv) {
        Ok(x) => x,
        Err(e) => e.exit(),
    };
    style::set_json(g.json);
    let cmd = match cmd {
        Some(c) => c,
        // hostside alone: the overview, as `--help` prints it.
        None => {
            let _ = tree.print_help();
            return;
        }
    };
    match &cmd {
        Cmd::Schema => {
            let doc = schema::document(&mut args::command());
            out(&serde_json::to_string_pretty(&doc).expect("a JSON document"));
            return;
        }
        Cmd::Completions { shell } => {
            completions(*shell);
            return;
        }
        _ => {}
    }
    let failed = if streams(&cmd) { EXIT_FAILED } else { EXIT_REFUSED };
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("hostside: the runtime: {e}");
            std::process::exit(failed);
        }
    };
    // The cap hint names `new`'s own flag, so only `new` prints it.
    let is_new = matches!(cmd, Cmd::New(_) | Cmd::Up { .. });
    let code = match rt.block_on(run(&g, cmd)) {
        Ok(code) => code,
        Err(e) => {
            term::restore();
            if let (true, Error::Broker { raw: body, .. }) = (g.json, &e) {
                raw(body);
            }
            eprintln!("hostside: {e}");
            // The cap hint names `new`'s own flag, so only `new` prints it; and only without
            // --json, like every hint: none is printed with --json.
            if is_new && !g.json && e.has_cap("persistent") {
                eprintln!("hostside: hint: hostside rm a kept sandbox, or retry with --no-keep");
            }
            // The refusal hints are for a person: none with --json, where the broker's body is
            // printed as it came.
            if !g.json {
                if let Some(hint) = e.hint() {
                    eprintln!("hostside: hint: {hint}");
                }
            }
            if matches!(e, Error::Usage(_)) {
                2
            } else {
                failed
            }
        }
    };
    // What still holds a connection ends here, and with it any ssh of ours (ssh.rs).
    rt.shutdown_background();
    // Not a return: a thread still reading stdin (the shell's) must not hold the exit.
    let _ = std::io::stdout().flush();
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    #[test]
    fn another_project_s_line_has_a_command_that_works_or_none() {
        let g = Global { sock: Some("/run/a b.sock".into()), ..Global::default() };
        let line = |dir: &str| other_project_line("dev", "/src/other", replace_command(&g, "dev", std::path::Path::new(dir)));
        assert!(line("/src/it's").ends_with(r"or replace that one on purpose: hostside --sock '/run/a b.sock' environment build dev '/src/it'\''s'"), "{}", line("/src/it's"));
        assert!(line("/src/a\nb").ends_with("or replace that one on purpose with hostside environment build, given this checkout's .hostside/env"), "{}", line("/src/a\nb"));
    }

    #[test]
    fn detached_hint_escapes_broker_id() {
        assert_eq!(detached_hint("box", "x\u{1b}\u{9b}\u{202e}\ny"), "hostside: x\\x1B\\x9B\\u{202e}\\x0Ay runs detached; follow it with: hostside logs box x\\x1B\\x9B\\u{202e}\\x0Ay");
    }

    #[test]
    fn a_left_out_line_escapes_its_name_and_reason() {
        assert_eq!(left_out_line("git.push", "not allowed on this sandbox: no"), "starting without git.push: not allowed on this sandbox: no");
        assert_eq!(left_out_line("b\ta", "no \"x\"\n"), "starting without b\\ta: no \"x\"\\n");
    }

    #[test]
    fn console_sanitizes_only_terminal_output() {
        let raw = "a\n\t\x1b]0;x\x07\u{9b}\u{202e}";
        assert_eq!(super::console_text(raw, false), raw);
        assert_eq!(super::console_text(raw, true), "a\n\t\\x1B]0;x\\x07\\x9B\\u{202e}");
    }

    use super::*;
    use clap::CommandFactory;
    use std::iter::once;

    #[tokio::test(start_paused = true)]
    async fn wait_notice_is_delayed_once_and_preserves_the_answer() {
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

        let notices = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&notices);
        let delayed = tokio::spawn(async move {
            wait_for_room(Some(10_000), move || { count.fetch_add(1, Ordering::SeqCst); }, async {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                "delayed answer"
            }).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_millis(1999)).await;
        assert_eq!(notices.load(Ordering::SeqCst), 0);
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(notices.load(Ordering::SeqCst), 1);
        tokio::time::advance(std::time::Duration::from_secs(8)).await;
        assert_eq!(delayed.await.unwrap(), "delayed answer");
        assert_eq!(notices.load(Ordering::SeqCst), 1);

        let notices = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&notices);
        let answered_at_1500_ms = tokio::spawn(async move {
            wait_for_room(Some(10_000), move || { count.fetch_add(1, Ordering::SeqCst); }, async {
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                "early answer"
            }).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_millis(1500)).await;
        assert_eq!(answered_at_1500_ms.await.unwrap(), "early answer");
        assert_eq!(notices.load(Ordering::SeqCst), 0);

        let notices = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&notices);
        let without_wait = tokio::spawn(async move {
            wait_for_room(None, move || { count.fetch_add(1, Ordering::SeqCst); }, async {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                "no-wait answer"
            }).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(10)).await;
        assert_eq!(without_wait.await.unwrap(), "no-wait answer");
        assert_eq!(notices.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn profiles_are_sent_as_one_or_a_list() {
        let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let new = |v: &[&str]| New { profiles: list(v), ..Default::default() };
        assert_eq!(create_body(&new(&[])), json!({}));
        assert_eq!(create_body(&new(&["github"])), json!({"profile": "github"}));
        // Two or more: `profiles`, in the order given, duplicates and all (the broker refuses those).
        assert_eq!(create_body(&new(&["github", "deps-rust"])), json!({"profiles": ["github", "deps-rust"]}));
        assert_eq!(create_body(&new(&["a", "a"])), json!({"profiles": ["a", "a"]}));
        // Host names of its own: `allow`, beside the profiles or alone.
        let mut with = new(&["github"]);
        with.allow = vec!["api.example.com".into()];
        assert_eq!(create_body(&with), json!({"profile": "github", "allow": ["api.example.com"]}));
        let mut alone = new(&[]);
        alone.allow = vec!["a.example.com".into(), "b.example.com".into()];
        assert_eq!(create_body(&alone), json!({"allow": ["a.example.com", "b.example.com"]}));
        let s = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(profile_body(&s(&["github"]), &[]), json!({"profile": "github"}));
        assert_eq!(profile_body(&s(&["github", "deps-rust"]), &s(&["a.example.com"])), json!({"profiles": ["github", "deps-rust"], "allow": ["a.example.com"]}));
        assert_eq!(profile_body(&[], &s(&["a.example.com"])), json!({"allow": ["a.example.com"]}), "--allow alone");
        let save = |v: &[&str]| EnvSave { name: "n".into(), sandbox: "b".into(), profiles: list(v), ..Default::default() };
        assert_eq!(environment_body(&save(&["github"]))["sandbox"], json!({"profile": "github"}));
        assert_eq!(environment_body(&save(&["github", "deps-rust"]))["sandbox"], json!({"profiles": ["github", "deps-rust"]}));
        assert_eq!(profile_key(&[]), None);
        // HS-158: `--allow` is `sandbox.allow`, beside profiles or alone; nothing sent when none.
        let own = EnvSave { allow: s(&["a.example.com", "b.example.com"]), ..save(&[]) };
        assert_eq!(environment_body(&own)["sandbox"], json!({"allow": ["a.example.com", "b.example.com"]}));
        // `--no-keep` is a default of not keeping; `--keep` one of keeping; neither, none.
        assert_eq!(environment_body(&EnvSave { no_keep: true, ..save(&[]) })["sandbox"], json!({"persistent": false}));
        assert!(environment_body(&save(&[]))["sandbox"].get("persistent").is_none());
        let both = EnvSave { allow: s(&["a.example.com"]), ..save(&["github"]) };
        assert_eq!(environment_body(&both)["sandbox"], json!({"profile": "github", "allow": ["a.example.com"]}));
        assert!(environment_body(&save(&[])).get("sandbox").is_none());
    }

    #[test]
    fn command_id_header_is_read_and_trimmed() {
        use hyper::header::{HeaderMap, HeaderValue};
        let mut h = HeaderMap::new();
        assert_eq!(command_id(&h), None);
        h.insert("broker-command-id", HeaderValue::from_static("   "));
        assert_eq!(command_id(&h), None);
        h.insert("broker-command-id", HeaderValue::from_static("c-42"));
        assert_eq!(command_id(&h), Some("c-42".into()));
        h.insert("broker-command-id", HeaderValue::from_static(" c-7 "));
        assert_eq!(command_id(&h), Some("c-7".into()));
    }

    #[test]
    fn wall_clock_before_window_end_refuses_matching() {
        assert!(clock_before_window_end(1040, 1039));
        assert!(!clock_before_window_end(1040, 1040));
        assert!(!clock_before_window_end(1040, 1041));
    }

    #[test]
    fn command_window_rejects_clock_steps() {
        let start = std::time::Instant::now();
        let end = start + std::time::Duration::from_millis(40);
        assert_eq!(command_window(1000, start, -60, end), None);
        assert_eq!(command_window(1000, start, 2140, end), None);
        assert_eq!(command_window(1000, start, 1040, end), Some((1000, 1040)));
    }

    #[test]
    fn a_run_finds_its_own_command() {
        let t = |s: &str| units::parse_time_ms(s).unwrap();
        let list = json!({"commands": [
            {"id": "c-9", "status": "running", "started_at": "2026-12-06T20:00:05.300Z"},
            {"id": "c-8", "status": "running", "started_at": "2026-12-06T20:00:01.010Z"},
            {"id": "c-6", "status": "running", "started_at": "2026-12-06T19:59:00.000Z"},
            {"id": "c-5", "status": "finished", "started_at": "2026-12-06T20:00:02.010Z"},
        ]});
        let w = |a: &str, b: &str| own_command(&list, t(a), t(b));
        assert_eq!(w("2026-12-06T20:00:01.000Z", "2026-12-06T20:00:01.040Z"), Own::Running("c-8".into()));
        assert_eq!(w("2026-12-06T20:00:02.000Z", "2026-12-06T20:00:02.040Z"), Own::Ended("c-5".into()));
        assert_eq!(w("2026-12-06T20:00:03.000Z", "2026-12-06T20:00:03.100Z"), Own::NotFound);
        assert_eq!(w("2026-12-06T20:00:01.016Z", "2026-12-06T20:00:01.040Z"), Own::NotFound, "only 5 ms of room");
        // Another command started in the same moment, even one that has ended: no guess.
        let two = json!({"commands": [
            {"id": "c-2", "status": "running", "started_at": "2026-12-06T20:00:01.010Z"},
            {"id": "c-1", "status": "finished", "started_at": "2026-12-06T20:00:01.030Z"},
        ]});
        assert_eq!(own_command(&two, t("2026-12-06T20:00:01.000Z"), t("2026-12-06T20:00:01.040Z")), Own::Many(2));
        assert_eq!(own_command(&json!({}), 0, 1), Own::NotFound);
    }

    #[test]
    fn logs_query_carries_only_what_was_given() {
        assert_eq!(logs_query(None, false), "");
        assert_eq!(logs_query(Some(4096), false), "?tail_bytes=4096");
        assert_eq!(logs_query(None, true), "?follow=false");
        assert_eq!(logs_query(Some(4096), true), "?tail_bytes=4096&follow=false");
    }

    #[test]
    fn bodies_carry_only_what_was_given() {
        assert_eq!(create_body(&New::default()), json!({}));
        assert_eq!(resume_body(None, None, None, None), json!({}));
        let n = New { mem_mib: Some(512), disk_mib: Some(2048), timeout_ms: Some(SessionTimeout::Ms(1_800_000)), ..New::default() };
        assert_eq!(create_body(&n), json!({"mem_mb": 512, "disk_mb": 2048, "timeout_ms": 1_800_000}));
        let n = New { grants: Some(GrantSel::Set("work".into())), ..New::default() };
        assert_eq!(create_body(&n), json!({"grant_set": "work"}));
        assert_eq!(resume_body(Some(8192), None, None, Some(&GrantSel::None)), json!({"disk_mb": 8192, "grants": []}));
        let n = New { wait_ms: Some(600_000), ..New::default() };
        assert_eq!(create_body(&n), json!({"wait_ms": 600_000}));
        assert_eq!(resume_body(None, None, Some(90_000), None), json!({"wait_ms": 90_000}));
        assert_eq!(resume_body(None, Some(SessionTimeout::Ms(7_200_000)), None, None), json!({"timeout_ms": 7_200_000}));
        assert_eq!(resume_body(None, Some(SessionTimeout::NoEnd), None, None), json!({"timeout_ms": "none"}));
        // --killed-first is a true, sent; without it nothing is, so the client's setting decides.
        assert_eq!(create_body(&New { killed_first: true, ..New::default() }), json!({"killed_first": true}));
        // --no-keep is a false, sent: it overrides an environment's keeping default.
        assert_eq!(create_body(&New { no_keep: true, ..New::default() }), json!({"persistent": false}));
        assert_eq!(create_body(&New { keep: Some(0), ..New::default() }), json!({"persistent": true}));
        let n = New { source: Some(Source::Environment("rust-base".into())), disk_mib: Some(12288), no_keep: true, ..New::default() };
        assert_eq!(create_body(&n), json!({"persistent": false, "disk_mb": 12288, "source": {"environment": "rust-base"}}));
        // An environment's save: the source, and only the defaults that were given.
        let save = EnvSave { name: "rust-base".into(), sandbox: "sw-dev-1".into(), ..EnvSave::default() };
        assert_eq!(environment_body(&save), json!({"source": {"sandbox": "sw-dev-1"}}));
        let save = EnvSave {
            profiles: vec!["deps-rust".into()],
            vcpus: Some(2),
            mem_mib: Some(1536),
            timeout_ms: Some(1_800_000),
            keep: Some(604_800_000),
            ..save
        };
        assert_eq!(
            environment_body(&save),
            json!({"source": {"sandbox": "sw-dev-1"},
                   "sandbox": {"profile": "deps-rust", "vcpus": 2, "mem_mib": 1536, "persistent": true,
                               "snapshot_expiry_ms": 604_800_000, "timeout_ms": 1_800_000}})
        );
        assert_eq!(env_path("rust-base"), "/v1/environments/rust-base");
    }

    #[test]
    fn every_command_has_both_forms_of_help() {
        // The tree as declared: the terse line beside the long text, for the schema too. A
        // command with subcommands (`environment`) has them each, at every depth.
        fn check(c: &clap::Command, path: &str) {
            assert!(c.get_about().is_some() && c.get_long_about().is_some(), "{path}");
            assert!(c.get_after_long_help().is_some_and(|t| t.to_string().contains("Exit status:")), "{path}");
            for a in c.get_arguments() {
                assert!(a.get_help().is_some(), "{path} {}", a.get_id().as_str());
            }
            schema::io(path);
            for sc in c.get_subcommands() {
                check(sc, &format!("{path} {}", sc.get_name()));
            }
        }
        let tree = args::Cli::command();
        assert!(tree.get_about().is_some() && tree.get_long_about().is_some());
        for c in tree.get_subcommands() {
            check(c, c.get_name());
        }
    }

    #[test]
    fn environment_commands_have_both_forms_of_help() {
        // The nested commands are in the tree and in the check above: say it, so a rename of
        // the noun cannot make that check pass by finding nothing.
        let tree = args::Cli::command();
        let env = tree.find_subcommand("environment").expect("environment");
        let names: Vec<&str> = env.get_subcommands().map(|c| c.get_name()).collect();
        assert_eq!(names, ["save", "build", "ls", "show", "rm"]);
        for c in env.get_subcommands() {
            assert!(c.get_about().is_some() && c.get_long_about().is_some(), "environment {}", c.get_name());
            assert!(c.get_after_long_help().is_some_and(|t| t.to_string().contains("Exit status:")), "environment {}", c.get_name());
        }
        let save = env.find_subcommand("save").unwrap().get_long_about().unwrap().to_string();
        // What a refusal means for the sandbox, in the words of docs/cli.md.
        assert!(save.contains("broker_upstream") && save.contains("broker_internal") && save.contains("sealed"), "{save}");
        assert!(save.contains("sealed nothing") && save.contains("still resumes"), "{save}");
    }

    #[test]
    fn git_commands_have_both_forms_of_help() {
        // Nested as `environment`'s are: in the tree, and in the check above; said here so a
        // rename cannot make that check pass by finding nothing.
        let tree = args::Cli::command();
        let git = tree.find_subcommand("git").expect("git");
        let names: Vec<&str> = git.get_subcommands().map(|c| c.get_name()).collect();
        assert_eq!(names, ["push", "fetch"]);
        for c in git.get_subcommands() {
            assert!(c.get_about().is_some() && c.get_long_about().is_some(), "git {}", c.get_name());
            assert!(c.get_after_long_help().is_some_and(|t| t.to_string().contains("Exit status:")), "git {}", c.get_name());
        }
        let push = git.find_subcommand("push").unwrap();
        let long = push.get_long_about().unwrap().to_string();
        // What is refused, in the words of docs/cli.md; and the first push's history.
        assert!(long.contains("fast-forward") && long.contains("would discard the sandbox's commits") && long.contains("--history"), "{long}");
        // -C is the noun's own, read before its command word, as git reads it.
        assert!(git.get_arguments().any(|a| a.get_short() == Some('C') && !a.is_global_set()));
        assert!(!push.get_arguments().any(|a| a.get_short() == Some('C')));
    }

    #[test]
    fn the_globals_are_listed_after_a_commands_own_flags() {
        let mut tree = args::command();
        tree.build();
        let run = tree.find_subcommand("run").expect("run");
        let (mut own, mut first_global) = (0, usize::MAX);
        for a in run.get_arguments().filter(|a| a.get_index().is_none() && !matches!(a.get_id().as_str(), "help" | "version")) {
            let ord = a.get_display_order();
            if a.is_global_set() { first_global = first_global.min(ord) } else { own = own.max(ord) }
        }
        assert!(own < first_global, "a command's own flags come first: own {own}, global {first_global}");
    }

    #[test]
    fn the_socket_rule() {
        let g = Global { sock: Some("/x/api.sock".into()), json: false, ..Default::default() };
        assert_eq!(socket(&g), Ok(PathBuf::from("/x/api.sock")));
    }

    /// The socket is resolved once for the command, links resolved (item 11): a `--sock` link
    /// changed after the first use changes neither the approval's host nor the connection.
    #[test]
    fn the_socket_is_resolved_once_through_its_links() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.sock"), "").unwrap();
        std::fs::write(dir.join("b.sock"), "").unwrap();
        std::os::unix::fs::symlink(dir.join("a.sock"), dir.join("link.sock")).unwrap();
        let g = Global { sock: Some(dir.join("link.sock").to_string_lossy().into_owned()), json: false, ..Default::default() };
        let a = std::fs::canonicalize(dir.join("a.sock")).unwrap();
        assert_eq!(socket(&g), Ok(a.clone()));
        std::fs::remove_file(dir.join("link.sock")).unwrap();
        std::os::unix::fs::symlink(dir.join("b.sock"), dir.join("link.sock")).unwrap();
        assert_eq!(socket(&g), Ok(a.clone()), "resolved once");
        assert_eq!(approval_host(&g), Some(a));
    }

    #[test]
    fn streaming_commands_fail_with_255() {
        let one = |a: &[&str]| args::parse(&mut args::command(), once("hostside").chain(a.iter().copied())).unwrap().1.unwrap();
        assert!(streams(&one(&["run", "b", "ls"])));
        assert!(!streams(&one(&["run", "b", "--detach", "ls"])));
        assert!(!streams(&one(&["ls"])));
    }

    #[test]
    fn the_conventional_socket_is_the_only_one_tried() {
        use std::path::Path;
        assert_eq!(pick_socket(Some("al"), |_| true), Ok(PathBuf::from("/run/hostside/al/api.sock")));
        // A socket left at the path of before the rename is not looked for.
        let e = pick_socket(Some("al"), |p: &Path| p.starts_with("/run/sandbox-broker")).unwrap_err();
        assert!(e.ends_with("(/run/hostside/al/api.sock is not there)"), "{e}");
        assert!(pick_socket(None, |_| true).is_err());
    }

    /// A Mac's `~/.hostside/api.sock`: taken when anything has the name, a dead forward's socket
    /// and a dangling link too, and refused when it is another user's.
    #[test]
    fn a_macs_socket_is_the_one_in_the_home_directory() {
        let _guard = tempfile::tempdir().unwrap();
        let home = _guard.path().join("d");
        let (dir, me) = (home.join(".hostside"), rustix::process::geteuid().as_raw());
        let sock = dir.join("api.sock");
        let none = home_socket(Some(&home), me).unwrap_err();
        assert!(none.starts_with("no broker socket: ") && none.contains(".hostside/api.sock is not there"), "{none}");
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |m| std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(m)).unwrap();
        mode(0o755);
        assert_eq!(home_socket(Some(&home), me).unwrap_err(), none);
        // A listener that is gone leaves its file: still the one.
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        assert_eq!(home_socket(Some(&home), me), Ok(sock.clone()));
        for m in [0o775, 0o757] {
            mode(m);
            assert!(home_socket(Some(&home), me).unwrap_err().contains("others may write in"));
        }
        mode(0o700);
        let other = home_socket(Some(&home), me + 1).unwrap_err();
        assert!(other.contains("belongs to another user") && other.contains(".hostside"), "{other}");
        std::fs::remove_file(&sock).unwrap();
        std::os::unix::fs::symlink(home.join("gone.sock"), &sock).unwrap();
        assert_eq!(home_socket(Some(&home), me), Ok(sock.clone()));
        // A link that cannot be followed is not taken for one to nothing.
        std::fs::remove_file(&sock).unwrap();
        std::os::unix::fs::symlink(&sock, &sock).unwrap();
        let e = home_socket(Some(&home), me).unwrap_err();
        assert!(e.starts_with("cannot look at what "), "{e}");
        // A link of ours to a file of root's: what answers there would not be ours.
        if me != 0 {
            std::fs::remove_file(&sock).unwrap();
            std::os::unix::fs::symlink("/", &sock).unwrap();
            let e = home_socket(Some(&home), me).unwrap_err();
            assert!(e.contains("api.sock belongs to another user (uid 0)"), "{e}");
        }
        assert!(home_socket(None, me).unwrap_err().contains("HOME is not set"));
    }

    #[test]
    fn a_branch_name_becomes_a_task() {
        for (branch, task) in [
            ("main", Some("main")),
            ("feature/Add-Login", Some("feature-add-login")),
            ("fix_the__thing", Some("fix-the-thing")),
            ("-x-", Some("x")),
            ("v1.2.3", Some("v1-2-3")),
            ("\u{e9}t\u{e9}", Some("t")),
            ("///", None),
            ("", None),
        ] {
            assert_eq!(task_of_branch(branch).as_deref(), task, "{branch:?}");
        }
        let long = format!("{}/{}", "a".repeat(40), "b".repeat(40));
        let t = task_of_branch(&long).unwrap();
        assert_eq!(t.len(), 64);
        assert!(args::command().find_subcommand("up").is_some());
        assert_eq!(not_sent_line(1), "1 path differs from the commit; the sandbox has the commit, without it");
        assert_eq!(not_sent_line(3), "3 paths differ from the commit; the sandbox has the commit, without them");
        // Whatever it makes is a task the broker takes.
        let cut = task_of_branch(&format!("{}/x", "a".repeat(63))).unwrap();
        assert_eq!(cut, "a".repeat(63), "a hyphen the cut leaves at the end is dropped");
    }
}

#[cfg(test)]
mod limit_tests {
    #[test]
    fn a_printed_command_says_the_sock_that_was_given() {
        let with = |s: Option<&str>| super::command_of(&super::Global { sock: s.map(String::from), ..Default::default() });
        assert_eq!(with(None).unwrap(), "hostside");
        let here = std::env::current_dir().unwrap();
        assert!(with(Some("broker.sock")).unwrap().contains(&format!("{}/broker.sock", here.display())));
        assert_eq!(with(Some("/run/hostside/dev/api.sock")).unwrap(), "hostside --sock /run/hostside/dev/api.sock");
        assert_eq!(with(Some("/tmp/my dir/it's.sock")).unwrap(), r"hostside --sock '/tmp/my dir/it'\''s.sock'");
        assert_eq!(with(Some(r"/tmp/a\b.sock")).unwrap(), r"hostside --sock '/tmp/a\b.sock'");
        assert_eq!(with(Some("/tmp/café.sock")).unwrap(), "hostside --sock '/tmp/café.sock'");
        assert_eq!(with(Some("/tmp/a\nb.sock")), None);
        assert_eq!(with(Some("/tmp/a\u{202e}b.sock")), None);
    }
    use super::*;

    /// Proposal 0016, `R-101`: `--for` with no name it limits is a usage error; with one, none.
    #[test]
    fn for_needs_a_name_it_limits() {
        let up = |grant: Vec<String>, for_ms| Cmd::Up { name: None, wait_ms: None, task: None, keep: None, no_keep: false, trust: None, allow_open_key_file: false, grant, for_ms, hold: vec![] };
        assert!(for_without_name(&up(vec![], Some(1))));
        assert!(!for_without_name(&up(vec!["a".into()], Some(1))));
        assert!(!for_without_name(&up(vec![], None)));
        let grants = |sel, for_ms| Cmd::Grants { name: "b".into(), sel, for_ms };
        assert!(for_without_name(&grants(GrantSel::None, Some(1))));
        assert!(for_without_name(&grants(GrantSel::Set("s".into()), Some(1))));
        assert!(!for_without_name(&grants(GrantSel::Grants(vec!["a".into()]), Some(1))));
        let edit = |add: Vec<String>, for_ms| Cmd::GrantsEdit { name: "b".into(), add, remove: vec!["x".into()], for_ms };
        assert!(for_without_name(&edit(vec![], Some(1))), "--remove alone has no name to limit");
        assert!(!for_without_name(&edit(vec!["a".into()], Some(1))));
        let new = |grants, for_ms| Cmd::New(New { grants, for_ms, ..New::default() });
        assert!(for_without_name(&new(None, Some(1))));
        assert!(!for_without_name(&new(Some(GrantSel::Grants(vec!["a".into()])), Some(1))));
        let import = |grants, for_ms| Cmd::Import(args::ImportOpts { grants, for_ms, ..Default::default() });
        assert!(for_without_name(&import(None, Some(1))));
        assert!(!for_without_name(&import(Some(GrantSel::Grants(vec!["a".into()])), Some(1))));
        let resume = |grants, for_ms| Cmd::Resume { name: "b".into(), disk_mib: None, timeout_ms: None, wait_ms: None, grants, for_ms, own: Default::default() };
        assert!(for_without_name(&resume(None, Some(1))));
        assert!(!for_without_name(&resume(Some(GrantSel::Grants(vec!["a".into()])), Some(1))));
    }

    /// Proposal 0016, `R-101`: a list written out gives its `--for` names the duration and sends
    /// each other name's `until` back exactly as read; `--for` wins for a name it is given.
    #[test]
    fn a_list_sends_its_limits_and_carries_the_kept_ones() {
        let mut body = json!({"grants": ["a.read", "b.write", "c.gone", "d.plain"]});
        let until = json!({"a.read": "2100-01-01T00:00:00.000Z", "b.write": "2100-01-01T00:00:00.123Z", "c.gone": "2020-01-01T00:00:00.000Z"});
        limit_grants(&mut body, &until, &["a.read".into()], Some(60_000));
        assert_eq!(body["grants"], json!(["a.read", "b.write", "c.gone", "d.plain"]), "{body}");
        assert_eq!(body["for_ms"], json!({"a.read": 60_000}), "{body}");
        assert_eq!(body["until"], json!({"b.write": "2100-01-01T00:00:00.123Z", "c.gone": "2020-01-01T00:00:00.000Z"}), "{body}");
        // Nothing to send: no list, nothing; a list with no limit to give writes neither key.
        let mut none = json!({"disk_mb": 1});
        limit_grants(&mut none, &until, &["a".into()], Some(1));
        assert_eq!(none, json!({"disk_mb": 1}));
        let mut plain = json!({"grants": ["a"]});
        limit_grants(&mut plain, &Value::Null, &[], None);
        assert_eq!(plain, json!({"grants": ["a"]}));
    }
}
