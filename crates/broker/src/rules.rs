//! The rules that need no I/O: ID shapes, what create may and may not carry,
//! which way the network may move, the secret-shape check, and the paths a
//! client sends as the guest's.

use crate::config::{ClientCfg, Config, Profile, Widen};
use crate::error::{cap, BrokerError};
use axum::http::StatusCode;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The one client tag allowed besides the forced `owner`.
pub fn valid_task(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Printable ASCII, as the spec requires of `cwd` and `path`.
pub fn printable(s: &str) -> bool {
    !s.is_empty() && s.len() <= 4096 && s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// The sandbox's directory in the guest's workspace (`/v1`'s `cwd`).
pub const SANDBOX_CWD: &str = "/work/sandbox";
/// The workspace's root, as a `/vercel` path used to be the image's.
pub const WORK: &str = "/work";

/// A path a client sends, in the guest's terms. The assistant's client sends the
/// image's old paths literally (`/vercel`, `/vercel/sandbox`: assistant-phase1),
/// so `/vercel/sandbox` is `/work/sandbox` and `/vercel` is `/work`; nothing
/// else moves. A path that merely starts with the word (`/vercelx`) is left.
pub fn guest_path(p: &str) -> String {
    if p == "/vercel" {
        return WORK.to_string();
    }
    if let Some(rest) = p.strip_prefix("/vercel/sandbox") {
        return format!("{SANDBOX_CWD}{rest}");
    }
    if let Some(rest) = p.strip_prefix("/vercel/") {
        return format!("{WORK}/{rest}");
    }
    p.to_string()
}

/// A `path` under a `cwd` (the sandbox's own when none is given), both as
/// the client sent them, as one absolute path in the guest's terms. An
/// absolute `path` stands alone.
pub fn resolve_path(cwd: Option<&str>, path: &str) -> String {
    if path.starts_with('/') {
        return guest_path(path);
    }
    let base = guest_path(cwd.unwrap_or(SANDBOX_CWD));
    format!("{}/{}", base.trim_end_matches('/'), path)
}

/// A create request after the rules: what the broker sends the runner and
/// the client, and what it remembers. The runner's body is built from it.
#[derive(Debug)]
pub struct CreatePlan {
    pub name: Option<String>,
    /// The profiles it is on, sorted (`["deny-all"]` when the create names none).
    pub profiles: Vec<String>,
    /// The sandbox's own host names (`allow`, SPEC.md, *A client's own hosts*): lowercased,
    /// sorted, once; empty for none.
    pub names: Vec<String>,
    /// The union of its profiles and its names (SPEC.md, *Profiles that compose*).
    pub profile: Profile,
    pub persistent: bool,
    pub vcpus: i64,
    pub timeout_ms: Length,
    /// The kept workspace's lifetime after a stop, in ms (persistent only).
    pub snapshot_expiry_ms: u64,
    pub mem_mb: i64,
    pub disk_mb: i64,
    pub task: Option<String>,
    /// The create's `env`, under every command's.
    pub env: BTreeMap<String, String>,
    /// `source.git`: a public clone the broker makes in the guest.
    pub source_git: Option<GitSource>,
    /// `source: {"from": "<name>"}`: start from that sandbox's kept workspace.
    pub source_from: Option<String>,
    /// `source: {"environment": "<name>"}`: a copy of that environment's disk (HS-88).
    pub source_environment: Option<String>,
    /// Active capability grant names of the host's menu (`R-10`).
    pub grants: Vec<String>,
    /// The client's own capabilities the create grants: the names of its `grants` that its own
    /// part has (proposal 0016, `R-90`), sorted. The part's other capabilities are held alone.
    pub own_granted: Vec<String>,
    /// Named grant set selected (or defaulted) on create, for `source.from` `own-profiles` checks.
    pub grant_set: Option<String>,
    /// The effective scopes of the grants the create narrowed (HS-64).
    pub scopes: crate::narrow::Scopes,
    /// The `per_minute`/`concurrent` the create gave its grants for this sandbox alone (HS-159).
    pub limits: crate::sandbox_limits::Limits,
    /// A trusted client's secret shape in its `env`, recorded and not refused.
    pub secret: Option<SecretFound>,
    /// The create asked `"killed_first": true`: kept in its row, and every boot of it is
    /// killed first. False when it left the field out (its client's setting decides, at each
    /// boot) or said `false` to a client whose setting is off.
    pub killed_first: bool,
}

#[derive(Debug, Clone)]
pub struct GitSource {
    pub url: String,
    pub depth: u64,
    /// `source.git.revision` as it was sent: nothing, a branch or tag's name, or a
    /// full commit id ([`is_commit_id`]).
    pub revision: Option<String>,
}

/// A full commit id: 40 hex digits (sha1) or 64 (a sha256 repository), in either case.
/// `clone --branch` never takes one, so the create fetches that commit instead ([`GitSource::steps`]).
pub fn is_commit_id(r: &str) -> bool {
    (r.len() == 40 || r.len() == 64) && r.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The object format a full commit id is made in, as `git init --object-format` names it:
/// a 64-digit id can only be a sha256 repository's commit, and the repository made for it
/// must be of the same format or the fetch refuses ("mismatched algorithms").
fn object_format(id: &str) -> Option<&'static str> {
    (id.len() == 64).then_some("sha256")
}

/// Shaped like an abbreviated commit id and like nothing else git names: 4 to 63 hex
/// digits (git abbreviates no shorter than 4), not a full one. A branch or a tag may
/// still be called that (`20261214` is a tag's name as much as a commit's), so it is
/// cloned as a name; when git finds no such name, the refusal says a full id works
/// ([`abbreviated_hint`]).
fn looks_abbreviated(r: &str) -> bool {
    (4..64).contains(&r.len()) && !is_commit_id(r) && r.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What a failed clone says of a revision that looks like an abbreviated commit id: git
/// cannot fetch by a short id, and a full one is checked out (HS-125).
pub fn abbreviated_hint(r: &str) -> Option<&'static str> {
    looks_abbreviated(r).then_some(
        "source.git.revision looks like an abbreviated commit id, which git cannot fetch: \
         give the commit's full id (40 hex digits, or 64 in a sha256 repository), or a branch or a tag by its name",
    )
}

impl GitSource {
    /// The revision as a full commit id, when it is one.
    pub fn commit_id(&self) -> Option<&str> {
        self.revision.as_deref().filter(|r| is_commit_id(r))
    }

    /// `git clone --depth <depth> --no-recurse-submodules [--branch <rev>] -- <url> <dir>`:
    /// the one step of a create whose revision is none, or a branch or a tag's name.
    pub fn argv(&self, dir: &str) -> Vec<String> {
        let mut argv = vec![
            "git".to_string(),
            "clone".to_string(),
            "--depth".to_string(),
            self.depth.to_string(),
            "--no-recurse-submodules".to_string(),
        ];
        if let Some(r) = &self.revision {
            argv.push("--branch".to_string());
            argv.push(r.clone());
        }
        argv.push("--".to_string());
        argv.push(self.url.clone());
        argv.push(dir.to_string());
        argv
    }

    /// The git commands the create runs in the guest, in order, each a plain exec as the
    /// clone runs (`/work`, the sandbox user, no env of the client's), under one `clone_secs`:
    /// the clone alone, or for a full commit id, which `clone --branch` never takes,
    ///
    /// - `git init` (`--object-format=sha256` for a 64-digit id: a sha256 repository's);
    /// - `git remote add -- origin <url>`: `origin` as a clone sets it, with the fetch
    ///   refspec of a clone of every branch (`+refs/heads/*:refs/remotes/origin/*`), so a
    ///   later `git fetch` there gets the branches as a full clone would;
    /// - `git fetch --depth <depth> --no-recurse-submodules -- origin <id>`: that commit and
    ///   `<depth> - 1` behind it, shallow (`.git/shallow`), no tag (none was named), no
    ///   submodule (as the clone's `--no-recurse-submodules`);
    /// - `git switch --detach -- <id>`: HEAD on that commit, detached (no branch is made:
    ///   the name would be the client's to choose). The working tree is the commit's.
    ///
    /// Nothing of the client's can be read as an option: the id is hex and the url is
    /// `https://` (both judged in [`git_source`]), and each stands after git's `--`. The first
    /// that fails ends the create (`broker_clone_failed`, git's words and exit code), as a
    /// clone's failure does; `tests/git_commit.rs` runs them with a real git.
    pub fn steps(&self, dir: &str) -> Vec<Vec<String>> {
        let Some(id) = self.commit_id() else {
            return vec![self.argv(dir)];
        };
        let git = |rest: &[&str]| -> Vec<String> {
            let mut a = vec!["git".to_string(), "-C".to_string(), dir.to_string()];
            a.extend(rest.iter().map(|s| s.to_string()));
            a
        };
        let mut init = vec!["init"];
        if let Some(f) = object_format(id) {
            init.extend(["--object-format", f]);
        }
        let depth = self.depth.to_string();
        vec![
            git(&init),
            git(&["remote", "add", "--", "origin", &self.url]),
            git(&["fetch", "--depth", &depth, "--no-recurse-submodules", "--", "origin", id]),
            git(&["switch", "--detach", "--", id]),
        ]
    }
}

/// A command request after the rules, as the agent's `exec` takes it.
#[derive(Debug, Clone)]
pub struct CommandPlan {
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// The names in `env` whose value was secret-shaped and let through
    /// because the client lists them in `secret_env_allow`. Names only.
    pub secret_env_used: Vec<String>,
    /// A trusted client's secret shape, recorded and not refused: the first found, in the
    /// check's order (the string, the args, the env).
    pub secret: Option<SecretFound>,
    /// The cwd in the guest's terms; `None` is the agent's default (`/work`).
    pub cwd: Option<String>,
    pub sudo: bool,
    /// Kept as the command's `timeout_at`.
    pub timeout_ms: Option<u64>,
    pub detach: bool,
}

const CREATE_FIELDS: &[&str] = &[
    "name",
    "task",
    "profile",
    "profiles",
    crate::profiles::ALLOW,
    "persistent",
    "vcpus",
    // The sizes have two names since 2026-12-06: `_mb` is the old one, kept
    // for now; both of one field in a body is `broker_bad_request`.
    "mem_mib",
    "disk_mib",
    "mem_mb",
    "disk_mb",
    "timeout_ms",
    "snapshot_expiry_ms",
    "env",
    "source",
    "grants",
    "grant_set",
    "for_ms",
    "until",
    "narrow",
    "limits",
    "wait_ms",
    // Taken out of the body by `take_wants` before `plan_create`, so `only` never sees it; a
    // field of a create all the same (`HS-216`), and of an environment's defaults beside
    // `grants`.
    "wants",
    // Taken out of the body by `take_own` before `plan_create`, so `only` never sees it; a
    // field of a create all the same.
    "own",
    // The named network grants (proposal 0019), taken out of the body before `plan_create`.
    "network",
    // HS-360: the sandbox is the first the host's OOM killer takes.
    "killed_first",
];
const COMMAND_FIELDS: &[&str] = &[
    "command",
    "args",
    "cwd",
    "env",
    "sudo",
    "timeout_ms",
    "detach",
];

fn only(body: &Map<String, Value>, fields: &[&str]) -> Result<(), BrokerError> {
    match body.keys().find(|k| !fields.contains(&k.as_str())) {
        Some(k) => Err(BrokerError::refused(format!("unknown field {k}"))),
        None => Ok(()),
    }
}

/// The most upstreams, and the most capabilities, one part may name (`own::MOST` in the
/// gateway).
pub const OWN_MOST: usize = 8;

/// The most an `own` may be, in bytes **written compactly**: the bytes the broker sends to the
/// runner, which is the client's value with its whitespace and its escapes gone (serde_json's
/// compact form of what the request parsed), not the bytes as the request sent them (DECIDED,
/// 2026-12-18: the limit is on what the runner takes, and that is the part as it travels). The
/// request's own size is bounded by the broker's 1 MiB for a JSON body (*Refusals*), so a part
/// under this may come in a request of up to that. The runner takes 64 KiB for a whole body
/// ([`crate::runner::BODY_MAX`]), and a create's or a start's is measured against it there, as
/// the bytes sent ([`crate::runner::Runner::boot`]). No constant of the gateway's or the
/// runner's: the headroom is the broker's, and SPEC.md says it.
pub const OWN_MAX: usize = 48 * 1024;
/// The refusal for a part over [`OWN_MAX`]: one fixed sentence, saying what is measured.
pub const OWN_TOO_BIG: &str = "own is over 48 KiB (49152 bytes) written compactly, as the broker sends it to the runner";

/// A create's or a resume's `own`, the client's own capabilities (proposal 0013; SPEC.md,
/// *A client's own capabilities*; docs/cap.md, *A trusted client's own capabilities*):
/// taken out of the body here, before anything reads a key of it aloud or logs a body,
/// and judged for who may send it and for its shape alone. The definitions are the
/// gateway's to judge, at the boot: the part is carried to the runner and written nowhere
/// (H-56).
///
/// Who may (H-62): a trusted client whose config writes neither `profiles` nor `widen`
/// ([`ClientCfg::may_own`]), whatever the part holds: judged first, so a client that may
/// not learns nothing of what the field holds.
///
/// The shape: an object; nothing in it but `upstreams`, `capabilities` and `keys`, each an
/// object (absent: empty); at most [`OWN_MOST`] upstreams and at most [`OWN_MOST`]
/// capabilities; every capability named by a grant's rule for a name, with no prefix
/// (proposal 0016, `R-86`); every `keys` name an `upstreams` name; at most [`OWN_MAX`] bytes
/// written compactly.
/// Nothing of it is quoted: no sentence repeats a key, a name or a byte of it.
pub fn take_own(a: &ClientCfg, m: &mut Map<String, Value>) -> Result<Option<crate::runner::OwnBody>, BrokerError> {
    let Some(v) = m.remove("own") else {
        return Ok(None);
    };
    if !a.may_own() {
        let why = if !a.trusted {
            "only a trusted client may send"
        } else if a.written.profiles {
            "this client's profiles are written in its config, so it may not send"
        } else {
            "this client's widen is written in its config, so it may not send"
        };
        return Err(BrokerError::refused(format!(
            "{why} its own capabilities (own); a grant from the operator's menu would do"
        )));
    }
    check_own(&v)?;
    Ok(Some(crate::runner::OwnBody::new(v)))
}

/// The shape of an `own` part ([`take_own`]): each refusal one fixed sentence, quoting
/// nothing of the field.
fn check_own(v: &Value) -> Result<(), BrokerError> {
    let Value::Object(o) = v else {
        return Err(BrokerError::bad("own must be a JSON object"));
    };
    if o.keys().any(|k| !matches!(k.as_str(), "upstreams" | "capabilities" | "keys")) {
        return Err(BrokerError::bad("own may only contain upstreams, capabilities and keys"));
    }
    let empty = Map::new();
    let part = |k: &str| match o.get(k) {
        None => Ok(&empty),
        Some(Value::Object(m)) => Ok(m),
        Some(_) => Err(BrokerError::bad("own's upstreams, capabilities and keys must each be a JSON object, or absent")),
    };
    let upstreams = part("upstreams")?;
    let capabilities = part("capabilities")?;
    let keys = part("keys")?;
    if upstreams.len() > OWN_MOST || capabilities.len() > OWN_MOST {
        return Err(BrokerError::bad("own may name at most 8 upstreams and at most 8 capabilities"));
    }
    if capabilities.keys().any(|n| !own_name_ok(n)) {
        return Err(BrokerError::bad(
            "each capability in own must be named as a grant is (^[a-z0-9][a-z0-9._-]{0,63}$)",
        ));
    }
    if keys.keys().any(|k| !upstreams.contains_key(k)) {
        return Err(BrokerError::bad("each name in own's keys must name an upstream of own's upstreams"));
    }
    if serde_json::to_vec(v).is_ok_and(|b| b.len() > OWN_MAX) {
        return Err(BrokerError::too_large(OWN_TOO_BIG));
    }
    Ok(())
}

/// A capability of a client's own, as the gateway names one: a grant's name
/// ([`crate::config::valid_cap_name`], the broker's copy of the menu's rule for a capability),
/// with no prefix (proposal 0016, `R-86`): `own.x` is a name like any other.
pub fn own_name_ok(name: &str) -> bool {
    crate::config::valid_cap_name(name)
}

/// A name as the gateway's menu takes an upstream's or a key's (`valid_plain_name`,
/// crates/cap-gateway/src/config.rs; the runner's `plain_name_ok`): `^[a-z0-9][a-z0-9_-]{0,63}$`,
/// a grant's name without its dots. A copy, pointed at its source: a test of this crate reads
/// it (`own_words_and_forms_are_the_gateway_s_own`).
pub fn valid_plain_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && b"_-".contains(&b))
        })
}

/// The `where` of a refused own part, as the gateway says it and the runner passes it on
/// (`RefusedOwn`, crates/runner/src/error.rs): `part`, or `upstream <name>`, `capability
/// <name>` or `key <name>`, the name as the menu's rule takes it (`(name)` standing in where
/// it does not). Only these forms are a client's to read
/// ([`crate::error::BrokerError::own_refused`]); anything else a runner says of a part is
/// today's failure, and nothing of it is passed on.
pub fn own_place_ok(place: &str) -> bool {
    if place == "part" {
        return true;
    }
    let Some((kind, name)) = place.split_once(' ') else { return false };
    let name_ok = |rule: fn(&str) -> bool| name == "(name)" || rule(name);
    match kind {
        "upstream" | "key" => name_ok(valid_plain_name),
        "capability" => name_ok(crate::config::valid_cap_name),
        _ => false,
    }
}

/// The capability names of an `own` part, sorted: what the audit's create and resume rows
/// carry of it, and nothing else.
pub fn own_names(v: &Value) -> Vec<String> {
    let mut names: Vec<String> = v
        .get("capabilities")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    names.sort();
    names
}

fn opt_str<'a>(m: &'a Map<String, Value>, k: &str) -> Result<Option<&'a str>, BrokerError> {
    match m.get(k) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(BrokerError::bad(format!("{k} must be a string"))),
    }
}

/// The body's `task`, a create's or a resume's.
pub fn opt_task(m: &Map<String, Value>) -> Result<Option<String>, BrokerError> {
    match opt_str(m, "task")? {
        Some(t) if !valid_task(t) => Err(BrokerError::refused("task must match ^[a-z0-9-]{1,64}$")),
        t => Ok(t.map(String::from)),
    }
}

fn opt_bool(m: &Map<String, Value>, k: &str) -> Result<Option<bool>, BrokerError> {
    match m.get(k) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(BrokerError::bad(format!("{k} must be a boolean"))),
    }
}

/// A positive integer, clamped to `max` (clamping only ever narrows).
fn opt_clamped(m: &Map<String, Value>, k: &str, max: u64) -> Result<Option<u64>, BrokerError> {
    match m.get(k) {
        None => Ok(None),
        Some(v) => match v.as_u64().filter(|n| *n > 0) {
            Some(n) => Ok(Some(n.min(max))),
            None => Err(BrokerError::bad(format!("{k} must be a positive integer"))),
        },
    }
}

/// The broker's own bounds past any runner, for a trusted client's ask with no limit of
/// its own (SPEC.md, *Trusted clients*): the most a runner's limits can be set to allow.
/// vCPUs: [`crate::config::MAX_VCPUS`].
pub use crate::config::{DISK_MIB_CEILING, MEM_MIB_CEILING, TIME_CEILING_MS};

/// The refusal for an ask past a ceiling above: `vcpus 20 is over 16, the most any host allows`.
pub fn past_ceiling(what: &str, n: impl std::fmt::Display, ceiling: impl std::fmt::Display) -> BrokerError {
    BrokerError::bad(format!("{what} {n} is over {ceiling}, the most any host allows"))
}

/// A create's or a default's `vcpus`: clamped to the client's `max_vcpus` (SPEC.md, *Limits:
/// clamped or refused*); for a trusted client whose budget states none, passed on and refused
/// past the broker's ceiling, the runner's own `too_big` judging the rest.
fn opt_vcpus(cfg: &Config, client: &str, m: &Map<String, Value>) -> Result<Option<u64>, BrokerError> {
    match cfg.vcpus_max(client) {
        Some(max) => opt_clamped(m, "vcpus", max as u64),
        None => opt_ceiling(m, "vcpus", crate::config::MAX_VCPUS as u64),
    }
}

/// A session's length: milliseconds, or no end (`"timeout_ms": "none"`, for a client whose
/// `timeout_max_ms = "none"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Length {
    Ms(u64),
    NoEnd,
}

/// The word for [`Length::NoEnd`], in a request, the sandbox object and the runner's call.
pub const NO_END: &str = "none";

impl serde::Serialize for Length {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Length::Ms(ms) => s.serialize_u64(*ms),
            Length::NoEnd => s.serialize_str(NO_END),
        }
    }
}

impl Length {
    /// The deadline of a session of this length that starts at `start_ms`.
    pub fn deadline_from(self, start_ms: i64) -> crate::runner::Deadline {
        match self {
            Length::Ms(ms) => crate::runner::Deadline::At(start_ms.saturating_add(i64::try_from(ms).unwrap_or(i64::MAX))),
            Length::NoEnd => crate::runner::Deadline::NoEnd,
        }
    }
}

/// A session's `timeout_ms` (a create's, a copy's, a resume's): as [`opt_time`] judges a number,
/// or `"none"`, which only a client with `timeout_max_ms = "none"` may ask, and any other is
/// refused in words, never clamped.
pub fn opt_length(a: &ClientCfg, m: &Map<String, Value>) -> Result<Option<Length>, BrokerError> {
    if m.get("timeout_ms").and_then(Value::as_str) == Some(NO_END) {
        if !a.no_end() {
            return Err(BrokerError::bad(
                "timeout_ms \"none\" (a session with no end) needs timeout_max_ms = \"none\" for this client in the broker's config, which only a trusted client may have; ask a number of ms",
            ));
        }
        return Ok(Some(Length::NoEnd));
    }
    Ok(opt_time(m, "timeout_ms", a.timeout_max_ms())?.map(Length::Ms))
}

/// A time (`timeout_ms`, an extend's `ms`): clamped to `max` where the client has one, else
/// passed on and refused past [`TIME_CEILING_MS`].
pub fn opt_time(m: &Map<String, Value>, k: &str, max: Option<u64>) -> Result<Option<u64>, BrokerError> {
    match max {
        Some(max) => opt_clamped(m, k, max),
        None => opt_ceiling(m, k, TIME_CEILING_MS),
    }
}

/// A positive integer, refused (`broker_bad_request`) over `ceiling`.
fn opt_ceiling(m: &Map<String, Value>, k: &str, ceiling: u64) -> Result<Option<u64>, BrokerError> {
    match m.get(k) {
        None => Ok(None),
        Some(v) => match v.as_u64().filter(|n| *n > 0) {
            Some(n) if n > ceiling => Err(past_ceiling(k, n, ceiling)),
            Some(n) => Ok(Some(n)),
            None => Err(BrokerError::bad(format!("{k} must be a positive integer"))),
        },
    }
}

/// `n` MiB of `what` (`mem`/`disk`) against the client's `max` (`Some`: `broker_quota` over it,
/// as ever), or against the broker's `ceiling` where a trusted client has none.
pub fn size_within(
    client: &str,
    what: &str,
    n: i64,
    max: Option<i64>,
    ceiling: i64,
) -> Result<(), BrokerError> {
    match max {
        Some(max) if n > max => Err(BrokerError::quota_cap(
            format!("{n} MiB of {} is over {client}'s {what}_mib_max ({max})", if what == "mem" { "memory" } else { "disk" }),
            if what == "mem" { cap::MEM } else { cap::DISK },
            None,
        )),
        None if n > ceiling => Err(past_ceiling(&format!("{what}_mib"), n, ceiling)),
        _ => Ok(()),
    }
}

/// An object of strings, each passed through the secret check, except the
/// values of the names in `exempt` (a command's `secret_env_allow`; a create
/// passes none). The second answer is the exempt names whose value was
/// secret-shaped and so let through, for the audit: names only.
fn env_map(
    v: &Value,
    secrets: &Secrets,
    exempt: &[String],
    record: Option<&mut Option<SecretFound>>,
) -> Result<(BTreeMap<String, String>, Vec<String>), BrokerError> {
    let mut record = record;
    let Value::Object(env) = v else {
        return Err(BrokerError::bad("env must be an object of strings"));
    };
    let mut out = BTreeMap::new();
    let mut used = Vec::new();
    for (k, v) in env {
        let s = v
            .as_str()
            .ok_or_else(|| BrokerError::bad("env values must be strings"))?;
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(BrokerError::bad("env names must match ^[A-Za-z0-9_]+$"));
        }
        if let Some(found) = record.as_deref_mut() {
            // A trusted client: recorded, the first only, and never refused.
            if found.is_none() {
                *found = secrets.find(s.as_bytes(), "env", Some(k));
            }
        } else if let Err(e) = secrets.check(s.as_bytes(), "env") {
            if !exempt.contains(k) {
                return Err(e);
            }
            used.push(k.clone());
        }
        out.insert(k.clone(), s.to_string());
    }
    Ok((out, used))
}

/// The network a body states, checks 1 to 5 of *Profiles that compose* with the client's own
/// names (`allow`) taken in: the profiles sorted, the names, and their union. `None` when the
/// body states neither profile keys nor `allow`. A body with `allow` and no profile key has
/// `deny-all` as its profiles, as a create that names none has. `prefix` is for a message
/// (`sandbox.` for an environment's defaults).
#[allow(clippy::type_complexity)] // the composed network the caller wants: its profiles, its names, and the union
pub fn judge_network(a: &ClientCfg, m: &Map<String, Value>, prefix: &str) -> Result<Option<(Vec<String>, Vec<String>, Profile)>, BrokerError> {
    let named = crate::profiles::parse(m, prefix)?;
    let names = crate::profiles::parse_allow(a, m, prefix)?;
    let named = match (named, names.is_empty()) {
        (None, true) => return Ok(None),
        (None, false) => vec!["deny-all".to_string()],
        (Some(named), _) => named,
    };
    let (sorted, union) = crate::profiles::judge(a, &named, &names)?;
    Ok(Some((sorted, names, union)))
}

/// A create's plan. `own` is the names of the create's own part (proposal 0013), for the rules
/// that read a name as the client's capability where the part has it (proposal 0016, `R-88`).
pub fn plan_create(
    cfg: &Config,
    client: &str,
    secrets: &Secrets,
    m: &Map<String, Value>,
    own: &[String],
) -> Result<CreatePlan, BrokerError> {
    let a = &cfg.clients[client];
    only(m, CREATE_FIELDS)?;
    let name = match m.get("name") {
        None => None,
        Some(Value::String(s)) if valid_env_name(s) => Some(s.clone()),
        _ => return Err(BrokerError::bad("name must match ^[a-z0-9][a-z0-9-]{0,39}$")),
    };
    let task = opt_task(m)?;
    // Its profiles where it judged its one: checks 1 to 5 (SPEC.md, *Profiles that compose*).
    let (profiles, names, profile) = judge_network(a, m, "")?.unwrap_or_else(|| (vec!["deny-all".to_string()], Vec::new(), Profile::DenyAll));
    let persistent = opt_bool(m, "persistent")?.unwrap_or(false);
    if persistent && !a.persistent_allowed {
        return Err(BrokerError::refused(
            "persistence is not allowed for this client",
        ));
    }
    let vcpus = opt_vcpus(cfg, client, m)?.unwrap_or(1) as i64;
    let timeout = opt_length(a, m)?.unwrap_or_else(|| Length::Ms(a.timeout_default()));
    // Sizes are refused over the cap, never clamped (SPEC.md, *Limits*). A trusted client with
    // no cap of its own is refused only past the broker's ceiling; the runner judges the rest.
    let mem_mb = opt_pos(m, "mem_mb", "mem_mib")?.unwrap_or(a.mem_mib_default);
    size_within(client, "mem", mem_mb, a.mem_mib_max(), MEM_MIB_CEILING)?;
    let disk_mb = opt_pos(m, "disk_mb", "disk_mib")?.unwrap_or(a.disk_mib_default);
    size_within(client, "disk", disk_mb, a.disk_mib_max(), DISK_MIB_CEILING)?;
    let snapshot_expiry_ms = if persistent {
        if m.contains_key("env") {
            return Err(BrokerError::refused(
                "env is refused on persistent sandboxes",
            ));
        }
        let max = cfg.limits.snapshot_expiration_max_ms;
        // A max of 0 disables the expiry: an omitted `snapshot_expiry_ms`
        // stores none, and one that asks is kept as asked (nothing to clamp
        // to) — the i64 column is the only ceiling, so a silly large ask is
        // clamped to it rather than wrapping negative in the table.
        opt_clamped(m, "snapshot_expiry_ms", if max == 0 { i64::MAX as u64 } else { max })?.unwrap_or(max)
    } else {
        if m.contains_key("snapshot_expiry_ms") {
            return Err(BrokerError::refused(
                "snapshot_expiry_ms needs persistent: true",
            ));
        }
        0
    };
    // A trusted client's shape is recorded, and not refused (SPEC.md, *Trusted clients*).
    let mut secret = None;
    let env = match m.get("env") {
        None => BTreeMap::new(),
        Some(env) => env_map(env, secrets, &[], a.trusted.then_some(&mut secret))?.0,
    };
    // A `source.environment` of the wrong shape is judged by the create before this (api.rs);
    // a `source` that is none of the three is told all three.
    let source_shape = || {
        BrokerError::refused("source is {\"git\": {…}}, {\"from\": \"<sandbox>\"} or {\"environment\": \"<name>\"}")
    };
    let (source_git, source_from, source_environment) = match m.get("source") {
        None => (None, None, None),
        Some(Value::Object(s)) if s.len() == 1 => match s.iter().next() {
            Some((k, Value::Object(g))) if k == "git" => {
                (Some(git_source(secrets, g, &profiles, &names, &profile)?), None, None)
            }
            Some((k, Value::String(n))) if k == "from" && valid_id(n) => (None, Some(n.clone()), None),
            Some((k, Value::String(n))) if k == "environment" && valid_env_name(n) => (None, None, Some(n.clone())),
            _ => return Err(source_shape()),
        },
        Some(_) => return Err(source_shape()),
    };
    let killed_first = opt_killed_first(a, m)?;
    let own_granted = own_granted(m, own);
    let (grants, grant_set) = match parse_grant_selection(a, m, own)? {
        Some((g, gs)) => (g, gs),
        None => {
            // The default grant set is a grant set (`R-88`): it never selects a client's capability.
            let default = a.default_grants();
            own_in_grant_set(&default, own)?;
            (default, a.default_grant_set.clone())
        }
    };
    let scopes = crate::narrow::effective(a, &[], &grants, crate::narrow::parse(m, own)?, &Default::default())?;
    let limits = crate::sandbox_limits::effective(a, &[], &grants, crate::sandbox_limits::parse(m, own)?, &Default::default())?;
    Ok(CreatePlan {
        name,
        profiles,
        names,
        profile,
        persistent,
        vcpus,
        timeout_ms: timeout,
        snapshot_expiry_ms,
        mem_mb,
        disk_mb,
        task,
        env,
        source_git,
        source_from,
        source_environment,
        grants,
        own_granted,
        grant_set,
        scopes,
        limits,
        secret,
        killed_first,
    })
}

/// A create's `killed_first` (HS-360): `true` makes the sandbox the first the host's OOM killer
/// takes, at every boot of it. Left out: the client's setting decides, at each boot. A create
/// may only make itself easier to kill, so `false` while the client's setting is on is refused,
/// never taken and ignored; `false` otherwise is what the sandbox is, and taken.
fn opt_killed_first(a: &ClientCfg, m: &Map<String, Value>) -> Result<bool, BrokerError> {
    match opt_bool(m, "killed_first")? {
        Some(false) if a.killed_first => Err(BrokerError::bad(
            "killed_first: false cannot be had: this client's sandboxes are the first to go when the host runs out of memory (the operator's killed_first), and a create may only make itself easier to kill, not harder. Leave the field out",
        )),
        asked => Ok(asked == Some(true)),
    }
}

// ------------------------------------------------------------ environments (HS-88)

/// An environment's name: `^[a-z0-9][a-z0-9-]{0,39}$` (SPEC.md, *Environments*).
pub fn valid_env_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=40).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The fields of an environment's `sandbox` defaults: what a create from it takes when it
/// does not say them itself. Nothing else is a default (a disk, an env, a task, a source, a
/// narrow).
pub const DEFAULT_FIELDS: &[&str] = &["profile", "profiles", crate::profiles::ALLOW, "grants", "grant_set", "wants", "describe", "vcpus", "mem_mib", "persistent", "snapshot_expiry_ms", "timeout_ms"];

/// The longest line of an environment's `describe` (proposal 0016, `R-94`), in characters.
pub const DESCRIBE_MAX: usize = 120;

/// A line of `describe`: 1 to [`DESCRIBE_MAX`] characters, none of them a control character.
/// The most names an environment's `grants`, `wants` or `describe` may have (proposal 0016,
/// stage 3): far more than any sandbox is granted.
pub const ENV_NAMES_MAX: usize = 256;

pub fn valid_describe(s: &str) -> bool {
    (1..=DESCRIBE_MAX).contains(&s.chars().count()) && !s.chars().any(|c| c.is_control() || invisible(c) || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// The strings of an array value; none for anything else.
pub fn string_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

/// A `PUT /v1/environments/{name}` body after its own shape pass (check 1, before any lock).
#[derive(Debug, Clone, PartialEq)]
pub struct EnvPut {
    /// The sandbox it is made from, by name (`source.sandbox`).
    pub sandbox: String,
    pub recipe: Option<String>,
    /// The `sandbox` defaults as sent, their shape checked; no name judged yet.
    pub defaults: Map<String, Value>,
}

/// Check 1 of an environment's `PUT`, the request alone, in SPEC's order: a field not
/// `source`, `recipe` or `sandbox` (refused); `source` not exactly `{"sandbox": "<id>"}`
/// (refused, as a create's `source` of the wrong kind is); `recipe` not 64 lowercase hex or
/// null (bad request); `sandbox` not an object (bad request); a key in it not a default's
/// (refused); a value of a shape a create would refuse as malformed, or `grants` with
/// `grant_set` (bad request). No name is judged here: [`plan_defaults`] judges them, under
/// the lock.
pub fn parse_env_put(a: &ClientCfg, m: &Map<String, Value>) -> Result<EnvPut, BrokerError> {
    only(m, &["source", "recipe", "sandbox"])?;
    let sandbox = match m.get("source") {
        Some(Value::Object(s)) if s.len() == 1 => match s.get("sandbox") {
            Some(Value::String(n)) if valid_id(n) => n.clone(),
            _ => return Err(env_source_shape()),
        },
        _ => return Err(env_source_shape()),
    };
    let recipe = match m.get("recipe") {
        None | Some(Value::Null) => None,
        Some(Value::String(r)) if r.len() == 64 && r.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => Some(r.clone()),
        Some(_) => return Err(BrokerError::bad("recipe must be 64 lowercase hex digits, or null")),
    };
    let defaults = match m.get("sandbox") {
        None => Map::new(),
        Some(Value::Object(d)) => d.clone(),
        Some(_) => return Err(BrokerError::bad("sandbox must be an object")),
    };
    if let Some(k) = defaults.keys().find(|k| !DEFAULT_FIELDS.contains(&k.as_str())) {
        return Err(BrokerError::refused(format!(
            "sandbox.{k} is not a default an environment keeps; it keeps {}",
            DEFAULT_FIELDS.join(", ")
        )));
    }
    let pos = |k: &str| match defaults.get(k) {
        Some(v) if !v.as_u64().is_some_and(|n| n > 0) => Err(BrokerError::bad(format!("sandbox.{k} must be a positive integer"))),
        _ => Ok(()),
    };
    // The profile keys at the profile's place: check 1 (both), then check 2 (the shape).
    crate::profiles::parse(&defaults, "sandbox.")?;
    crate::profiles::parse_allow(a, &defaults, "sandbox.")?;
    match defaults.get("grants") {
        Some(Value::Array(a)) if a.iter().all(Value::is_string) => {}
        None => {}
        Some(_) => return Err(BrokerError::bad("sandbox.grants must be an array of capability names (strings)")),
    }
    if defaults.get("grant_set").is_some_and(|v| !v.is_string()) {
        return Err(BrokerError::bad("sandbox.grant_set must be a string"));
    }
    pos("vcpus")?;
    if defaults.get("mem_mib").is_some_and(|v| !v.as_i64().is_some_and(|n| n > 0)) {
        return Err(BrokerError::bad("sandbox.mem_mib must be a positive integer"));
    }
    if defaults.get("persistent").is_some_and(|v| !v.is_boolean()) {
        return Err(BrokerError::bad("sandbox.persistent must be a boolean"));
    }
    pos("snapshot_expiry_ms")?;
    pos("timeout_ms")?;
    if defaults.contains_key("grants") && defaults.contains_key("grant_set") {
        return Err(BrokerError::bad("cannot combine grants with grant_set"));
    }
    // `wants` (proposal 0016, `R-106`): names, each by the rule for a capability's name, granted
    // at a create from the environment where someone supplies them. Never judged against the
    // menu: a name nobody supplies is left out at the create. Beside a list of `grants` only:
    // a grant set selects the menu's names, and the two do not make one list. The rules are a
    // create's field's too (HS-216): one code for both.
    let wants = match defaults.get("wants") {
        None => Vec::new(),
        Some(v) => parse_wants("sandbox.wants", v, "an environment keeps at most 256")?,
    };
    refuse_wants_and_grant_set(&defaults)?;
    let grants = string_list(defaults.get("grants"));
    // A bound on each list, judged before anything that walks two of them; then sets, so that
    // the checks below are linear in the lists, not quadratic.
    for (key, n) in [("grants", grants.len()), ("describe", defaults.get("describe").and_then(Value::as_object).map_or(0, |d| d.len()))] {
        if n > ENV_NAMES_MAX {
            return Err(BrokerError::bad(format!("sandbox.{key} has {n} entries; an environment keeps at most {ENV_NAMES_MAX}")));
        }
    }
    refuse_wanted_and_granted("sandbox.grants", "sandbox.wants", &grants, &wants)?;
    // `describe` (`R-106`): a line for a name of `grants` or `wants`.
    match defaults.get("describe") {
        None => {}
        Some(Value::Object(d)) => {
            for (name, line) in d {
                if !grants.contains(name) && !wants.contains(name) {
                    return Err(BrokerError::bad(format!("sandbox.describe: {name:?} is in neither sandbox.grants nor sandbox.wants")));
                }
                if !line.as_str().is_some_and(valid_describe) {
                    return Err(BrokerError::bad(format!("sandbox.describe: {name:?} must be one line of 1 to {DESCRIBE_MAX} characters, none a control, invisible or line-separator character")));
                }
            }
        }
        Some(_) => return Err(BrokerError::bad("sandbox.describe must be an object of capability names and lines")),
    }
    Ok(EnvPut { sandbox, recipe, defaults })
}

fn env_source_shape() -> BrokerError {
    BrokerError::refused("an environment's source is {\"sandbox\": \"<sandbox>\"}")
}

/// A `wants` list as a create's field or an environment's `sandbox` default states it
/// (proposal 0016, `R-106`; HS-216): an array of capability names, each by the rule for a
/// grant's name, at most [`ENV_NAMES_MAX`] of them; `broker_bad_request` otherwise. `key` is
/// the field as a refusal names it; `bound`, the phrase for its most.
pub fn parse_wants(key: &str, v: &Value, bound: &str) -> Result<Vec<String>, BrokerError> {
    let shape = || BrokerError::bad(format!("{key} must be an array of capability names (strings, by the rule for a grant's name)"));
    let Value::Array(w) = v else { return Err(shape()) };
    if w.iter().any(|n| !n.as_str().is_some_and(crate::config::valid_cap_name)) {
        return Err(shape());
    }
    let wants = string_list(Some(v));
    if wants.len() > ENV_NAMES_MAX {
        return Err(BrokerError::bad(format!("{key} has {} entries; {bound}", wants.len())));
    }
    Ok(wants)
}

/// `wants` beside `grant_set` (`broker_bad_request`): a grant set selects the menu's names,
/// and the two do not make one list. One rule for a create's field and an environment's
/// default (HS-216).
pub fn refuse_wants_and_grant_set(m: &Map<String, Value>) -> Result<(), BrokerError> {
    if m.contains_key("wants") && m.contains_key("grant_set") {
        return Err(BrokerError::bad("cannot combine wants with grant_set; name grants instead"));
    }
    Ok(())
}

/// A name of both `grants` and `wants` (`broker_bad_request`): a name is needed or wanted,
/// not both. One rule for a create's field and an environment's default (HS-216); the keys
/// as a refusal names the two fields.
pub fn refuse_wanted_and_granted(gkey: &str, wkey: &str, grants: &[String], wants: &[String]) -> Result<(), BrokerError> {
    let held: BTreeSet<&String> = grants.iter().collect();
    if let Some(both) = wants.iter().find(|w| held.contains(w)) {
        return Err(BrokerError::bad(format!("{wkey}: {both:?} is in {gkey} too; a name is needed or wanted, not both")));
    }
    Ok(())
}

/// Check 3 of an environment's `PUT`: its defaults judged as a create of this client's
/// would be, and against the sandbox it is made from (`profile`, `grants` and their scopes,
/// as a `source.from` create against its source), in SPEC's order. The defaults to keep,
/// `vcpus`, `timeout_ms` and `snapshot_expiry_ms` clamped as a create clamps them.
pub fn plan_defaults(
    cfg: &Config,
    client: &str,
    defaults: &Map<String, Value>,
    row_profile: &str,
    row_allow: Option<&str>,
    row_grants: &[String],
    row_scopes: &crate::narrow::Scopes,
) -> Result<Map<String, Value>, BrokerError> {
    plan_defaults_judged(cfg, client, defaults, row_profile, row_allow, row_grants, row_scopes).map(|(kept, _)| kept)
}

/// [`plan_defaults`], and whether the defaults are wider than the sandbox, which a trusted
/// client with no `widen` may make and `tighten-only` would refuse (`widened: true` on the
/// row). The sandbox is never a revoked one: the `PUT` refuses that first.
pub fn plan_defaults_judged(
    cfg: &Config,
    client: &str,
    defaults: &Map<String, Value>,
    row_profile: &str,
    row_allow: Option<&str>,
    row_grants: &[String],
    row_scopes: &crate::narrow::Scopes,
) -> Result<(Map<String, Value>, bool), BrokerError> {
    let a = &cfg.clients[client];
    // The profiles first: checks 3 to 5 of a list (SPEC.md, *Profiles that compose*).
    let named = judge_network(a, defaults, "sandbox.")?;
    let persistent = opt_bool(defaults, "persistent")?;
    if persistent == Some(true) && !a.persistent_allowed {
        return Err(BrokerError::refused("persistence is not allowed for this client"));
    }
    if let Some(mem) = opt_pos(defaults, "mem_mb", "mem_mib")? {
        size_within(client, "mem", mem, a.mem_mib_max(), MEM_MIB_CEILING)?;
    }
    if defaults.contains_key("snapshot_expiry_ms") && persistent != Some(true) {
        return Err(BrokerError::refused("sandbox.snapshot_expiry_ms needs sandbox.persistent: true"));
    }
    // For a client that may send its own capabilities, a name of `grants` is not judged against
    // the menu here (proposal 0016, `R-106`): one that is not configured may be the client's, and
    // each create from the environment judges it. It is held to the rule for a name; the menu's
    // names among them are judged as ever.
    let theirs: Vec<String> = if a.may_own() {
        let theirs: Vec<String> = string_list(defaults.get("grants")).into_iter().filter(|n| !a.grants.contains_key(n)).collect();
        if let Some(bad) = theirs.iter().find(|n| !crate::config::valid_cap_name(n)) {
            return Err(BrokerError::bad(format!("sandbox.grants: {bad:?} is not a capability's name")));
        }
        theirs
    } else {
        Vec::new()
    };
    // Only a list the body wrote is judged (proposal 0016, `R-106`): with none, the environment
    // has none, and the default grant set a create from it may get is the create's, judged at
    // that create against the record's limit (`R-55`), where the create can name another.
    let selection = parse_grant_selection(a, defaults, &theirs)?;
    // Against the sandbox's last, read under the config as it is now; defaults that name none
    // are `deny-all`, as a create that names none is.
    let (list, names, union) = named.clone().unwrap_or_else(|| (vec!["deny-all".to_string()], Vec::new(), Profile::DenyAll));
    let mut widened = crate::profiles::judge_switch(a, &crate::profiles::now(cfg, client, row_profile, row_allow), &list, &names, &union, false)?;
    // A default takes the configured scopes of its grants (it narrows nothing).
    if let Some((grants, grant_set)) = selection {
        let scopes = crate::narrow::Scopes::new();
        widened |= judge_grant_switch(
            a,
            row_grants,
            &grants,
            grant_set.as_deref(),
            false,
            crate::narrow::widens(a, row_grants, row_scopes, &grants, &scopes),
        )?
        .1;
    }
    let mut kept = defaults.clone();
    // A list is kept sorted; the one key the `PUT` named, never both.
    if let (Some((sorted, _, _)), true) = (&named, defaults.contains_key("profiles")) {
        kept.insert("profiles".into(), json!(sorted));
    }
    // The names kept are the names judged: lowercased, sorted, once.
    if let Some((_, names, _)) = &named {
        if !names.is_empty() {
            kept.insert(crate::profiles::ALLOW.into(), json!(names));
        }
    }
    if let Some(v) = opt_vcpus(cfg, client, defaults)? {
        kept.insert("vcpus".into(), v.into());
    }
    if let Some(t) = opt_time(defaults, "timeout_ms", a.timeout_max_ms())? {
        kept.insert("timeout_ms".into(), t.into());
    }
    let max = cfg.limits.snapshot_expiration_max_ms;
    if let Some(e) = opt_clamped(defaults, "snapshot_expiry_ms", if max == 0 { i64::MAX as u64 } else { max })? {
        kept.insert("snapshot_expiry_ms".into(), e.into());
    }
    Ok((kept, widened))
}

/// A create's body with an environment's defaults merged in (SPEC.md, *A create from an
/// environment*): `{profile, profiles}`, `{grants, grant_set, wants}` and
/// `{persistent, snapshot_expiry_ms}` are each taken whole, and only when the body says none
/// of the group; `vcpus`, `mem_mib` (said also as `mem_mb`) and `timeout_ms` one by one.
pub fn apply_defaults(body: &mut Map<String, Value>, defaults: &Map<String, Value>) {
    let groups: [&[&str]; 3] = [&["profile", "profiles", crate::profiles::ALLOW], &["grants", "grant_set", "wants"], &["persistent", "snapshot_expiry_ms"]];
    for group in groups {
        if group.iter().any(|k| body.contains_key(*k)) {
            continue;
        }
        for k in group {
            if let Some(v) = defaults.get(*k) {
                body.insert(k.to_string(), v.clone());
            }
        }
    }
    for (k, also) in [("vcpus", None), ("mem_mib", Some("mem_mb")), ("timeout_ms", None)] {
        if body.contains_key(k) || also.is_some_and(|a| body.contains_key(a)) {
            continue;
        }
        if let Some(v) = defaults.get(k) {
            body.insert(k.to_string(), v.clone());
        }
    }
}

/// What a create's reading of `wants` kept (HS-216).
pub struct Wants {
    /// The kept names the menu has. Each is judged alone, at the place in the create where
    /// its grants are judged against the environment's record or a `source.from` sandbox, by
    /// the rule a grants change is ([`judge_grant_switch`] with [`crate::narrow::widens`]);
    /// a `broker_widen` there leaves it out.
    pub menu: Vec<String>,
    /// The names left out, with the reason each is gone: the create's answer's `left_out`.
    pub left_out: Vec<(String, String)>,
    /// Whether a `wants` was read at all (the create's own field, or an environment's stored
    /// one): the create's answer carries `left_out` only when it was.
    pub read: bool,
}

/// The reason a create's answer names for a wanted name neither the sandbox's own part nor
/// the client's menu has (HS-216).
pub const WANT_UNSUPPLIED: &str = "neither this sandbox's own capabilities nor the host's menu has it";

/// A create's `wants` (HS-216), its own field as sent or an environment's stored one read as
/// it (`R-106`: a create that states no list takes the environment's by the group's rule in
/// [`apply_defaults`]). Each wanted name is granted where the create's own part or the
/// client's menu has it, and left out where neither does. The body's `grants` become the
/// list the create states: the kept names extend them, so `wants` alone is a list of its own
/// and gets no default grant set (`R-107`), and a kept name of the own part is the client's,
/// as a grant of that name is. A name left out takes its `narrow` and `limits` entries with it,
/// each judged before it goes. The `wants` key is taken out of the body; what it made is
/// `grants`.
pub fn take_wants(a: &ClientCfg, m: &mut Map<String, Value>, own: &[String]) -> Result<Wants, BrokerError> {
    let Some(v) = m.get("wants") else {
        return Ok(Wants { menu: Vec::new(), left_out: Vec::new(), read: false });
    };
    let wants = parse_wants("wants", v, "at most 256")?;
    refuse_wants_and_grant_set(m)?;
    // The list as sent, whatever is in it: `parse_grant_selection` judges its entries, so a bad
    // one is refused beside a `wants` as it is alone.
    let mut names = match m.get("grants") {
        None => Vec::new(),
        Some(Value::Array(sent)) => sent.clone(),
        Some(_) => return Err(BrokerError::bad("grants must be an array of capability names (strings)")),
    };
    refuse_wanted_and_granted("grants", "wants", &string_list(m.get("grants")), &wants)?;
    let mut wanted = BTreeSet::new();
    let mut left_out = Vec::new();
    // Once each: a name sent twice is one name.
    for w in wants.into_iter().collect::<BTreeSet<String>>() {
        if own.iter().any(|o| o == &w) || a.grants.contains_key(&w) {
            wanted.insert(w);
        } else {
            left_out.push((w, WANT_UNSUPPLIED.to_string()));
        }
    }
    // A name left out takes its scope and its limits with it, judged first as any name's are: a
    // bad entry is refused whoever it is for. (Its `for_ms` and `until` stay in the body for the
    // caller to judge: `create_attempt`.)
    let gone: Vec<String> = left_out.iter().map(|(w, _)| w.clone()).collect();
    let mut take = |key: &str| -> Map<String, Value> {
        let Some(Value::Object(o)) = m.get_mut(key) else { return Map::new() };
        gone.iter().filter_map(|w| o.remove(w).map(|v| (w.clone(), v))).collect()
    };
    let (narrow, limits) = (take("narrow"), take("limits"));
    crate::narrow::effective(a, &[], &gone, Some(&narrow), &Default::default())?;
    crate::sandbox_limits::effective(a, &[], &gone, Some(&limits), &Default::default())?;
    let menu: Vec<String> = wanted.iter().filter(|w| !own.contains(*w)).cloned().collect();
    names.extend(wanted.iter().map(|w| json!(w)));
    m.insert("grants".into(), json!(names));
    m.remove("wants");
    Ok(Wants { menu, left_out, read: true })
}

/// An environment's `stale` (SPEC.md, *Stale*), computed as it is read: `true` when the
/// environment it was built on is gone, has another build than it records, or is itself
/// stale; else `null` when its `base` is null, there is no reading of its runner's image, or
/// the one beneath is `null`; else whether its `base` differs from that image.
///
/// Walked, not recursed, so no chain is too deep for an answer: first down the chain to its
/// bottom, each link checked (a broken one anywhere makes every environment above it `true`);
/// then up from the bottom, where the first environment whose own judgement is not `false`
/// decides (`true` or `null`), else `false`. Builds only go up, so a chain with every link
/// current cannot loop; one that does (a table edited by hand) is `null`.
pub fn stale(env: &crate::db::Env, lookup: &dyn Fn(&str) -> Option<crate::db::Env>, image: &dyn Fn(&str) -> Option<String>) -> Option<bool> {
    let mut seen = std::collections::HashSet::new();
    let mut chain = vec![env.clone()];
    loop {
        let at = chain.last().expect("never empty");
        if !seen.insert(at.name.clone()) {
            return None;
        }
        let Some(from) = at.from_name.clone() else { break };
        match lookup(&from) {
            None => return Some(true),
            Some(f) if Some(f.build) != at.from_build => return Some(true),
            Some(f) => chain.push(f),
        }
    }
    // Its own judgement: its base against the image.
    let own = |e: &crate::db::Env| match (e.base.as_deref(), image(&e.runner)) {
        (Some(base), Some(now)) => Some(base != now),
        _ => None,
    };
    chain.iter().rev().map(own).find(|j| *j != Some(false)).unwrap_or(Some(false))
}

/// A field of a body under either of its names: `None` when neither is
/// there, and `broker_bad_request` when both are, as they are one field
/// however it is named (2026-12-06: `mem_mib` and `disk_mib` are the names,
/// `_mb` the old ones, kept for now).
pub fn either<'a>(
    m: &'a Map<String, Value>,
    old: &str,
    new: &str,
) -> Result<Option<&'a Value>, BrokerError> {
    match (m.get(old), m.get(new)) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(BrokerError::bad(format!(
            "{old} and {new} are the same field: give one of them"
        ))),
        (Some(v), None) | (None, Some(v)) => Ok(Some(v)),
    }
}

/// Which of a field's two names the body used (`either`): the new one unless
/// the old one is there.
fn said_as(m: &Map<String, Value>, old: &'static str, new: &'static str) -> &'static str {
    if m.contains_key(old) { old } else { new }
}

/// A positive integer under either of its names (`mem_mb`, `mem_mib`):
/// refused over the cap by the caller.
fn opt_pos(m: &Map<String, Value>, old: &'static str, new: &'static str) -> Result<Option<i64>, BrokerError> {
    let Some(v) = either(m, old, new)? else { return Ok(None) };
    let k = said_as(m, old, new);
    v.as_i64()
        .filter(|n| *n > 0)
        .map(Some)
        .ok_or_else(|| BrokerError::bad(format!("{k} must be a positive integer")))
}

/// A public repo only: https, no credentials anywhere, and from a host the
/// create profile allows. The guest clones it through its proxy under that
/// profile, which would refuse another host too; this check refuses it
/// before a guest is booted, and says why.
fn git_source(
    secrets: &Secrets,
    g: &Map<String, Value>,
    profiles: &[String],
    names: &[String],
    profile: &Profile,
) -> Result<GitSource, BrokerError> {
    if g.keys()
        .any(|k| !["url", "depth", "revision"].contains(&k.as_str()))
    {
        return Err(BrokerError::refused(
            "source.git takes url, depth and revision only; no credentials",
        ));
    }
    let url = opt_str(g, "url")?.ok_or_else(|| BrokerError::bad("source.git.url is required"))?;
    let rest = url.strip_prefix("https://").unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || !printable(url) || url.contains(' ') {
        return Err(BrokerError::refused(
            "source.git.url must be a public https URL without credentials",
        ));
    }
    let host = git_host(authority).ok_or_else(|| {
        BrokerError::refused(
            "source.git.url must name its host plainly: a DNS name, with no port, IP literal, \
             percent-encoding or trailing dot",
        )
    })?;
    let decoded_suffix = decode_git_suffix(&rest[authority.len()..])?;
    if !host_allowed(profile, &host) && !names.is_empty() {
        // The network as the switch rule's message names it: profiles joined by `+`, then the names.
        return Err(BrokerError::refused(format!(
            "a git source must come from a host the create's network allows; {} doesn't allow {host}",
            crate::profiles::network_text(profiles, names)
        )));
    }
    if !host_allowed(profile, &host) {
        return Err(BrokerError::refused(format!(
            "a git source must come from a host the create profile allows; \
             profile {} doesn't allow {host}",
            crate::profiles::joined(profiles)
        )));
    }
    // The whole URL, path and query included (SEC-CRED-03, HS-225): a token in a query
    // parameter or a path segment is a credential as much as one in the authority, and the
    // clone would send it out of the guest to the host. Checked on both the raw and
    // percent-decoded URL for every client: a git source is public by the rules above already.
    secrets.check(url.as_bytes(), "source.git.url")?;
    let mut decoded_url = Vec::with_capacity("https://".len() + authority.len() + decoded_suffix.len());
    decoded_url.extend_from_slice(b"https://");
    decoded_url.extend_from_slice(authority.as_bytes());
    decoded_url.extend_from_slice(&decoded_suffix);
    secrets.check(&decoded_url, "source.git.url")?;
    let depth = match g.get("depth") {
        None => 1,
        Some(d) => d
            .as_u64()
            .filter(|d| *d > 0)
            .ok_or_else(|| BrokerError::bad("source.git.depth must be a positive integer"))?,
    };
    let revision = match opt_str(g, "revision")? {
        None => None,
        Some(r) => {
            let ok = (1..=200).contains(&r.len())
                && r.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b));
            if !ok {
                return Err(BrokerError::bad(
                    "source.git.revision must match ^[A-Za-z0-9._/-]{1,200}$",
                ));
            }
            secrets.check(r.as_bytes(), "source.git.revision")?;
            Some(r.to_string())
        }
    };
    Ok(GitSource { url: url.to_string(), depth, revision })
}

/// Percent-decodes the path/query/fragment of a git URL: valid `%XX` escapes are
/// decoded, while a malformed `%` or a decoded control or non-space whitespace character
/// is refused (`%20` is allowed for paths such as Azure DevOps projects with spaces).
fn decode_git_suffix(suffix: &str) -> Result<Vec<u8>, BrokerError> {
    let b = suffix.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = suffix
                .get(i + 1..i + 3)
                .filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
                .ok_or_else(|| BrokerError::refused("source.git.url contains a malformed percent-escape"))?;
            let v = u8::from_str_radix(hex, 16)
                .map_err(|_| BrokerError::refused("source.git.url contains a malformed percent-escape"))?;
            if v.is_ascii_control() {
                return Err(BrokerError::refused(
                    "source.git.url contains a percent-encoded control character",
                ));
            }
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    if let Ok(s) = std::str::from_utf8(&out) {
        if s.chars().any(|c| c.is_control() || (c.is_whitespace() && c != ' ')) {
            return Err(BrokerError::refused(
                "source.git.url contains a percent-encoded control or whitespace character",
            ));
        }
    }
    Ok(out)
}

/// The host of a git URL's authority, lowercased, if nothing about it is
/// ambiguous: a name the runner's policy would take (`names::name_fault`, the
/// rule of crates/proxy/src/name.rs, the one the config's profiles and a
/// client's own names are judged by), and nothing else. That rules out a
/// port, IPv6 brackets, percent-encoding, a backslash and a trailing dot,
/// and every IPv4 literal a resolver or git might read as one — not only a
/// dotted quad (`192.0.2.4`) but a shorthand (`127.1`, `1.2.3`), octal
/// (`0177.0.0.1`), hex (`0x7f.0.0.1`) or a bare integer (`0x7f000001`,
/// `2130706433`), none of which has a dot or ends in a label that is not a
/// digit — and a `*`, which only a policy entry's wildcard may carry.
fn git_host(authority: &str) -> Option<String> {
    let host = authority.to_ascii_lowercase();
    (!host.contains('*') && hostside_frame::names::name_fault(&host).is_none()).then_some(host)
}

/// Does the profile let the VM reach `host` (lowercase)? `deny-all` allows no
/// host and `allow-all` any. An allowlist matches exactly; an entry `*.d` is
/// read as a suffix match, any host ending in `.d` (so not `d` itself). Any
/// other `*` in an entry matches nothing here, since a host never holds one.
fn host_allowed(profile: &Profile, host: &str) -> bool {
    match profile {
        Profile::DenyAll => false,
        Profile::AllowAll => true,
        Profile::Allow(list) => list.iter().any(|d| match d.strip_prefix("*.") {
            Some(suffix) => host
                .strip_suffix(suffix)
                .is_some_and(|sub| sub.len() > 1 && sub.ends_with('.')),
            None => d == host,
        }),
    }
}

pub fn plan_command(a: &ClientCfg, secrets: &Secrets, m: &Map<String, Value>) -> Result<CommandPlan, BrokerError> {
    only(m, COMMAND_FIELDS)?;
    let command = opt_str(m, "command")?
        .filter(|c| !c.is_empty())
        .ok_or_else(|| BrokerError::bad("command is required"))?;
    // A trusted client's shapes are recorded, the first one found, and not refused.
    let mut secret = None;
    if a.trusted {
        secret = secrets.find(command.as_bytes(), "command", None);
    } else {
        secrets.check(command.as_bytes(), "command")?;
    }
    let args = match m.get("args") {
        None => vec![],
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(String::from)
                    .ok_or_else(|| BrokerError::bad("args must be strings"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err(BrokerError::bad("args must be an array of strings")),
    };
    for arg in &args {
        if !a.trusted {
            secrets.check(arg.as_bytes(), "args")?;
        } else if secret.is_none() {
            secret = secrets.find(arg.as_bytes(), "args", None);
        }
    }
    let detach = opt_bool(m, "detach")?.unwrap_or(false);
    let mut argv = vec![command.to_string()];
    argv.extend(args);
    let cwd = match opt_str(m, "cwd")? {
        None => None,
        Some(cwd) if !printable(cwd) => {
            return Err(BrokerError::bad("cwd must be printable ASCII"))
        }
        Some(cwd) => {
            let p = guest_path(cwd);
            if !p.starts_with('/') {
                return Err(BrokerError::bad("cwd must be an absolute path"));
            }
            Some(p)
        }
    };
    let mut secret_env_used = Vec::new();
    let env = match m.get("env") {
        None => BTreeMap::new(),
        Some(env) => {
            let (env, used) = env_map(env, secrets, &a.secret_env_allow, a.trusted.then_some(&mut secret))?;
            secret_env_used = used;
            env
        }
    };
    let sudo = opt_bool(m, "sudo")?.unwrap_or(false);
    let timeout_ms = opt_time(m, "timeout_ms", a.timeout_max_ms())?;
    Ok(CommandPlan { argv, env, secret_env_used, secret, cwd, sudo, timeout_ms, detach })
}

/// `has` is every profile the client may name, as `GET /v1/status` lists them.
pub fn unknown_profile(name: &str, has: &[String]) -> BrokerError {
    BrokerError::new(
        StatusCode::BAD_REQUEST,
        "broker_unknown_profile",
        format!("no profile {name:?} for this client (has: {})", has.join(", ")),
    )
}

fn widen_err(msg: impl Into<String>) -> BrokerError {
    BrokerError::new(StatusCode::FORBIDDEN, "broker_widen", msg)
}

/// `own` on a resume or a copy of a sandbox an operator revoked (H-63, proposal 0013): a revoked
/// sandbox gains nothing new, and this is a widening's refusal as every other way to add to one
/// is (`broker_widen`, 403). The sentence is the caller's.
pub fn own_after_revoke(msg: impl Into<String>) -> BrokerError {
    widen_err(msg)
}

/// A revoked sandbox gains no capability of its client's (proposal 0016): of the client's names
/// `granting` asks for, one not granted already (`granted`) is refused, `broker_widen`, as the
/// menu's names are refused a widening on a revoked sandbox.
pub fn own_regrant_after_revoke(revoked: bool, granting: &[String], granted: &[String]) -> Result<(), BrokerError> {
    match granting.iter().find(|n| revoked && !granted.contains(n)) {
        Some(n) => Err(widen_err(format!("this sandbox was revoked by an operator: {n} of its client's may not be granted on it"))),
        None => Ok(()),
    }
}

/// The refusal of a `narrow` or a `limits` that names a capability the sandbox's own part has
/// (proposal 0016, `R-88`): one fixed sentence, `broker_refused` (403). In that sandbox the name
/// is the client's capability, which has no scope and no limits of the menu's to narrow; what
/// tells it is the supplier, never the name's spelling ([`own_narrowed`]).
pub const OWN_NARROWED: &str =
    "narrow and limits are of grants from the host's menu; a capability the sandbox's own part has is the client's, and takes neither";

/// [`OWN_NARROWED`] where `keys` (a `narrow`'s or a `limits`' keys) has a name of `own`, the names
/// of the sandbox's own part.
pub fn own_narrowed<'a>(mut keys: impl Iterator<Item = &'a String>, own: &[String]) -> Result<(), BrokerError> {
    if keys.any(|k| own.contains(k)) {
        return Err(BrokerError::refused(OWN_NARROWED));
    }
    Ok(())
}

/// The refusal of a grant set, named or the client's default, that has a name the sandbox's own
/// part has (proposal 0016, `R-88`; the sentence of `R-90`): a grant set selects capabilities
/// of the host's menu only, so a list that would select a client's must be written out.
/// One fixed sentence, `broker_refused` (403). A resume that sends an own part and no `grants`
/// selects its stored grants, which are a list of the menu's too: the same refusal where one of
/// them is a name the part has.
pub const OWN_IN_GRANT_SET: &str =
    "a grant set, or a resume's stored grants, selects capabilities of the host's menu only, and this sandbox's own part has a capability of a name it has: write grants out";

/// [`OWN_IN_GRANT_SET`] where `selected` (a grant set's names) has a name of `own`.
pub fn own_in_grant_set(selected: &[String], own: &[String]) -> Result<(), BrokerError> {
    if selected.iter().any(|n| own.contains(n)) {
        return Err(BrokerError::refused(OWN_IN_GRANT_SET));
    }
    Ok(())
}

pub type GrantSelection = (Vec<String>, Option<String>);

/// The client's capabilities a request's `grants` grants: the names of it that `own` has, sorted;
/// none when it has no `grants` list ([`parse_grant_selection`] judges its shape).
///
/// `own` is the names of the sandbox's own part (proposal 0013), for the request's session: in
/// that sandbox each is the client's capability (proposal 0016, `R-88`). A `grants` list may name
/// one, and it is taken as the client's: [`parse_grant_selection`] never looks it up in the
/// client's grants and leaves it out of the list it returns, which is the menu's grants alone. A
/// name of neither is refused as an unknown grant is, whatever its spelling (`R-102`). A
/// `grant_set` that has a name of `own` is refused, [`OWN_IN_GRANT_SET`]: a grant set selects the
/// menu's only (`R-90`), the client's default one included.
pub fn own_granted(m: &Map<String, Value>, own: &[String]) -> Vec<String> {
    let Some(Value::Array(arr)) = m.get("grants") else { return Vec::new() };
    let set: BTreeSet<String> = arr.iter().filter_map(Value::as_str).filter(|s| own.iter().any(|o| o == s)).map(str::to_string).collect();
    set.into_iter().collect()
}

/// A resume with no `grants` whose stored menu grant `name` this resume's own part also has: in
/// the sandbox the name would be the client's, and a stored menu grant is the host's, so the
/// resume says which by writing `grants` out. `broker_refused` (403), naming it.
pub fn own_in_stored(stored: &[String], own: &[String]) -> Result<(), BrokerError> {
    match stored.iter().find(|n| own.contains(n)) {
        Some(n) => Err(BrokerError::refused(format!(
            "this sandbox was granted {n} from the host's menu, and this resume's own part has a capability of that name: write grants out (with {n} for the client's, without it for neither)"
        ))),
        None => Ok(()),
    }
}

/// A resume with no `grants` of a sandbox granted a capability from its client that this resume's
/// own part does not have (proposal 0016, `R-111`): `broker_refused` (403), naming it. A resume
/// never reads a name that was the client's as the menu's, and never drops a granted one unsaid.
pub fn own_not_sent(name: &str) -> BrokerError {
    BrokerError::refused(format!(
        "this sandbox was granted {name} from its client, and this resume sends no capability of that name: send it in own, or write grants out"
    ))
}

/// Parses `"grants"` or `"grant_set"` from a request body (`R-10`, `H-12`).
/// Returns `Ok(None)` if neither field is present.
///
/// See [`own_granted`] for `own`.
pub fn parse_grant_selection(
    a: &ClientCfg,
    m: &Map<String, Value>,
    own: &[String],
) -> Result<Option<GrantSelection>, BrokerError> {
    match (m.get("grants"), m.get("grant_set")) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(BrokerError::bad("cannot combine grants with grant_set")),
        (Some(v), None) => {
            let Value::Array(arr) = v else {
                return Err(BrokerError::bad(
                    "grants must be an array of capability names (strings)",
                ));
            };
            let mut set = BTreeSet::new();
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    BrokerError::bad("grants must be an array of capability names (strings)")
                })?;
                if own.iter().any(|o| o == s) {
                    continue;
                }
                if !a.grants.contains_key(s) {
                    return Err(widen_err(format!(
                        "capability grant {s:?} is not configured for this client"
                    )));
                }
                set.insert(s.to_string());
            }
            Ok(Some((set.into_iter().collect(), None)))
        }
        (None, Some(v)) => {
            let Some(name) = v.as_str() else {
                return Err(BrokerError::bad("grant_set must be a string"));
            };
            let Some(list) = a.grant_sets.get(name) else {
                return Err(widen_err(format!(
                    "grant_set {name:?} is not configured for this client"
                )));
            };
            let sorted: Vec<String> = list.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect();
            own_in_grant_set(&sorted, own)?;
            Ok(Some((sorted, Some(name.to_string()))))
        }
    }
}

/// Validates and normalizes a grant change from `cur` to `next` under `a.widen` (`R-10`, `H-12`).
pub fn check_grant_switch(
    a: &ClientCfg,
    cur: &[String],
    next: &[String],
    next_set: Option<&str>,
) -> Result<Vec<String>, BrokerError> {
    check_grant_switch_revoked(a, cur, next, next_set, false, false)
}

/// Like [`check_grant_switch`], enforcing tighten-only when `revoked` is set (`F-7`).
/// `scope_widens`: some kept grant's scope comes out past its current one
/// ([`crate::narrow::widens`]), which tighten-only refuses; own-profiles allows
/// it as it allows the names (the narrow was held to the configured scope).
pub fn check_grant_switch_revoked(
    a: &ClientCfg,
    cur: &[String],
    next: &[String],
    next_set: Option<&str>,
    revoked: bool,
    scope_widens: bool,
) -> Result<Vec<String>, BrokerError> {
    let cur_set: BTreeSet<&str> = cur
        .iter()
        .map(String::as_str)
        .filter(|n| a.grants.contains_key(*n))
        .collect();
    let mut next_set_names = BTreeSet::new();
    for n in next {
        if !a.grants.contains_key(n) {
            return Err(widen_err(format!(
                "capability grant {n:?} is not configured for this client"
            )));
        }
        next_set_names.insert(n.as_str());
    }
    let ok = match (revoked, a.widen) {
        (true, _) | (false, Widen::TightenOnly) => next_set_names.is_subset(&cur_set) && !scope_widens,
        (false, Widen::OwnProfiles) => {
            next_set_names.is_empty()
                || next_set_names.is_subset(&cur_set)
                || next_set.is_some_and(|s| a.grant_sets.contains_key(s))
        }
    };
    if !ok {
        return Err(widen_err(
            "this client may not widen capability grants on this sandbox",
        ));
    }
    Ok(next_set_names.into_iter().map(String::from).collect())
}

/// Validates that `next` only preserves or narrows `cur` (used on `resume`, `H-12`).
pub fn check_grant_narrow_only(
    a: &ClientCfg,
    cur: &[String],
    next: &[String],
) -> Result<Vec<String>, BrokerError> {
    let cur_set: BTreeSet<&str> = cur
        .iter()
        .map(String::as_str)
        .filter(|n| a.grants.contains_key(*n))
        .collect();
    let mut next_set_names = BTreeSet::new();
    for n in next {
        if !a.grants.contains_key(n) {
            return Err(widen_err(format!(
                "capability grant {n:?} is not configured for this client"
            )));
        }
        next_set_names.insert(n.as_str());
    }
    if !next_set_names.is_subset(&cur_set) {
        return Err(widen_err(
            "resume may not widen capability grants past stored grants",
        ));
    }
    Ok(next_set_names.into_iter().map(String::from).collect())
}

/// The names of `next`, each one the client's config has (`broker_widen` for one it has not:
/// the rule no client is lifted from).
fn configured_names<'a>(a: &ClientCfg, next: &'a [String]) -> Result<BTreeSet<&'a str>, BrokerError> {
    let mut names = BTreeSet::new();
    for n in next {
        if !a.grants.contains_key(n) {
            return Err(widen_err(format!(
                "capability grant {n:?} is not configured for this client"
            )));
        }
        names.insert(n.as_str());
    }
    Ok(names)
}

/// [`check_grant_switch_revoked`] for a caller, and whether the change is one `tighten-only`
/// would have refused (more names, or `scope_widens`). A trusted client with no `widen` on a
/// sandbox the operator has not revoked is not judged on that: the answer is the change's names
/// and `true` for a widening, for its audit row. A grant named that is not configured is
/// refused for every client. Any other caller is judged as before and the flag is `false`.
pub fn judge_grant_switch(
    a: &ClientCfg,
    cur: &[String],
    next: &[String],
    next_set: Option<&str>,
    revoked: bool,
    scope_widens: bool,
) -> Result<(Vec<String>, bool), BrokerError> {
    if revoked || a.widen_rule().is_some() {
        return check_grant_switch_revoked(a, cur, next, next_set, revoked, scope_widens).map(|n| (n, false));
    }
    let names = configured_names(a, next)?;
    let cur_set: BTreeSet<&str> = cur.iter().map(String::as_str).filter(|n| a.grants.contains_key(*n)).collect();
    let widened = !names.is_subset(&cur_set) || scope_widens;
    Ok((names.into_iter().map(String::from).collect(), widened))
}

/// [`check_grant_narrow_only`] (a resume's selection) for a caller, and whether the selection
/// is wider than the stored grants. Lifted as [`judge_grant_switch`] is; a grant not
/// configured is refused for every client.
pub fn judge_grant_narrow(a: &ClientCfg, cur: &[String], next: &[String], revoked: bool) -> Result<(Vec<String>, bool), BrokerError> {
    if revoked || a.widen_rule().is_some() {
        return check_grant_narrow_only(a, cur, next).map(|n| (n, false));
    }
    let names = configured_names(a, next)?;
    let cur_set: BTreeSet<&str> = cur.iter().map(String::as_str).filter(|n| a.grants.contains_key(*n)).collect();
    let widened = !names.is_subset(&cur_set);
    Ok((names.into_iter().map(String::from).collect(), widened))
}

/// The tested list of secret shapes (the assistant's client keeps the same list), full shapes
/// with real lengths and alphabets, plus the shape of the broker tokens of the
/// TCP days (`BROKER_TOKEN_SHAPE`). ASCII word boundaries, as in JavaScript.
/// Beside each, the plain name a refusal says it by: the kind of secret, never
/// a byte of it.
const SHAPES: &[(&str, &str)] = &[
    (r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----", "a private key"),
    (r"\bglsa_[A-Za-z0-9]{16,}_[0-9a-f]{8}\b", "a GLM API key"),
    (r"\beyJrIjoi[A-Za-z0-9+/=]{20,}", "an encoded JSON token"),
    (r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})", "a GitHub token"),
    (r"\bsk-(?:or-v1-|ant-|proj-)?[A-Za-z0-9_-]{32,}", "an API key"),
    (r"\btskey-[A-Za-z0-9-]{20,}", "a Tailscale key"),
    (r"\bxox[abposr]-[A-Za-z0-9-]{10,}", "a Slack token"),
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "an AWS key"),
    (r"\btk_[a-z0-9]{29}\b", "an access token"),
    (r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "a JWT"),
    (r"\bBearer\s+[A-Za-z0-9._~+/-]{24,}=*", "a bearer token"),
    (r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]{3,}@", "credentials in a URL"),
    (r"\bhttps?://[0-9a-f]{32}@", "credentials in a URL"),
    (BROKER_TOKEN_SHAPE, "a broker token"),
];

/// The name a refusal gives a shape of the operator's own (`secret_patterns_extra`).
const OWN_PATTERN: &str = "a pattern from secret_patterns_extra";

/// The longest entry name a refusal shows; a longer one is left out.
const PATH_MAX: usize = 1024;

/// The bearer tokens the bot's clients held while they reached the broker over
/// TCP: `sbk_` and 32 random bytes in base64url. None is made or accepted any
/// more (every listener is a unix socket), but the bot's host may still hold
/// its old two, and no ordinary text has this shape, so env, args and uploads
/// are still refused one.
const BROKER_TOKEN_SHAPE: &str = r"\bsbk_[A-Za-z0-9_-]{43}";

/// A known value shorter than this is ignored, as in the assistant's client.
/// The secret-shape check. It refuses; it never strips. A refusal names the
/// kind of secret by its plain name, and for an upload the file it is in
/// when the tar said so; never a byte of the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFound {
    /// The kind's plain name, as a refusal would give it.
    pub shape: String,
    /// `command`, `args` or `env`.
    pub place: &'static str,
    /// For `env`, the variable's name.
    pub env: Option<String>,
}

/// Where a private key's block ends: after the end of the first `-----END ... PRIVATE KEY-----`
/// line at or after `from`; `None` when the text has none.
fn private_key_end(hay: &[u8], from: usize) -> Option<usize> {
    const END: &[u8] = b"-----END ";
    let mut i = from;
    while let Some(p) = hay[i..].windows(END.len()).position(|w| w == END) {
        let line_start = i + p;
        let line_end = hay[line_start..].iter().position(|&b| b == b'\n').map_or(hay.len(), |n| line_start + n);
        let line = &hay[line_start..line_end];
        if line.windows(b"PRIVATE KEY".len()).any(|w| w == b"PRIVATE KEY") {
            return Some(line_end);
        }
        i = line_start + END.len();
    }
    None
}

pub struct Secrets {
    /// Every shape in one regex: what a scan runs.
    all: regex::bytes::Regex,
    /// Each shape alone, with its name: what a refusal says it found.
    shapes: Vec<Shape>,
}

struct Shape {
    re: regex::bytes::Regex,
    name: String,
}

impl Secrets {
    /// What is wrong with the config's own patterns, each named by its place: the pattern is not
    /// quoted, as it may hold the secret it looks for.
    pub fn problems(extra: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for (i, p) in extra.iter().enumerate() {
            let entry = format!("secret_patterns_extra: entry {}", i + 1);
            match regex::bytes::Regex::new(&format!("(?-u)(?:{p})")) {
                Err(regex::Error::CompiledTooBig(_)) => out.push(format!("{entry} is too large a regex")),
                Err(_) => out.push(format!("{entry} is an invalid regex")),
                Ok(re) if re.is_match(b"") => out.push(format!("{entry} matches the empty string, so it would refuse what holds no secret")),
                Ok(_) => {}
            }
        }
        // Each good alone, and too large together.
        if out.is_empty() {
            out.extend(Secrets::new(extra).err());
        }
        out
    }

    pub fn new(extra: &[String]) -> Result<Secrets, String> {
        let mut pats: Vec<String> = SHAPES.iter().map(|(p, _)| p.to_string()).collect();
        pats.extend(extra.iter().cloned());
        let re = format!("(?-u)(?:{})", pats.join(")|(?:"));
        // The error text would quote the pattern; don't pass it on.
        let all = regex::bytes::Regex::new(&re).map_err(|_| "secret_patterns_extra: the entries do not make one regex together (they are too large, or two have a group of one name)")?;
        let mut shapes = Vec::with_capacity(pats.len());
        for (p, name) in SHAPES
            .iter()
            .map(|(p, n)| (*p, *n))
            .chain(extra.iter().map(|p| (p.as_str(), OWN_PATTERN)))
        {
            // The same flags as in `all`, so each shape matches as it does there.
            let re = regex::bytes::Regex::new(&format!("(?-u)(?:{p})")).map_err(|_| "secret_patterns_extra: invalid regex")?;
            shapes.push(Shape { re, name: name.to_string() });
        }
        Ok(Secrets { all, shapes })
    }

    pub fn check(&self, hay: &[u8], what: &str) -> Result<(), BrokerError> {
        if self.all.is_match(hay) {
            return Err(self.refusal(hay, what, None));
        }
        Ok(())
    }

    /// The refusal for a shape in `hay` (which has one): the leftmost, by its
    /// name, and in `file` when that is known.
    fn refusal(&self, hay: &[u8], what: &str, file: Option<&str>) -> BrokerError {
        let mut message = format!("{what} contains a known secret shape");
        if let Some(shape) = self.leftmost(hay) {
            message.push_str(&format!(" ({})", shape.name));
        }
        if let Some(file) = file {
            message.push_str(&format!(" in {file}"));
        }
        message.push_str("; refused (nothing was stripped)");
        BrokerError::new(StatusCode::FORBIDDEN, "broker_secret", message)
    }

    /// What a trusted client's secret shape is recorded as (SPEC.md, *Trusted clients*): the
    /// plain name of the shape that matches first in `hay`, or `None`. Never the value.
    pub fn find(&self, hay: &[u8], place: &'static str, env: Option<&str>) -> Option<SecretFound> {
        if !self.all.is_match(hay) {
            return None;
        }
        let shape = self.leftmost(hay).map_or_else(|| "a secret".to_string(), |s| s.name.clone());
        Some(SecretFound { shape, place, env: env.map(String::from) })
    }

    /// `s` with each span that matches a shape written `[secret]`.
    ///
    /// A private key's shape is its header line alone, but the key is the whole block: from the
    /// header to the end of its `-----END ... PRIVATE KEY-----` line, or to the end of the
    /// text when it has none, is written `[secret]`.
    pub fn redact(&self, s: &str) -> String {
        self.redact_open(s).0
    }

    /// [`Self::redact`], and whether a private key's block is still open at the end of `s`: a
    /// header with no `END` line after it.
    fn redact_open(&self, s: &str) -> (String, bool) {
        let hay = s.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(hay.len());
        let mut at = 0;
        let mut open = false;
        while let Some(m) = self.all.find_at(hay, at) {
            out.extend_from_slice(&hay[at..m.start()]);
            let mut end = m.end();
            let found = &hay[m.start()..m.end()];
            if found.starts_with(b"-----BEGIN ") && found.ends_with(b"PRIVATE KEY-----")
                || found.starts_with(b"-----BEGIN ") && found.ends_with(b"PRIVATE KEY BLOCK-----")
            {
                end = private_key_end(hay, end).unwrap_or_else(|| {
                    open = true;
                    hay.len()
                });
            }
            out.extend_from_slice(b"[secret]");
            // A zero-length match cannot happen (every shape has a length); guard the loop anyway.
            at = end.max(m.start() + 1);
        }
        out.extend_from_slice(&hay[at.min(hay.len())..]);
        (String::from_utf8_lossy(&out).into_owned(), open)
    }

    /// What a trusted client's command row keeps of its `argv`: each argument [`Self::redact`]ed,
    /// and a private key's block split over several arguments written `[secret]` whole, from
    /// its header to the argument that holds its `END` line, or to the last argument without one.
    pub fn redact_argv(&self, argv: &[String]) -> Vec<String> {
        let mut open = false;
        argv.iter()
            .map(|w| {
                let (out, still) = if !open {
                    self.redact_open(w)
                } else if let Some(e) = private_key_end(w.as_bytes(), 0) {
                    // The block ends in this argument: what follows its END line is judged anew.
                    let (rest, o) = self.redact_open(&w[e..]);
                    (format!("[secret]{rest}"), o)
                } else {
                    ("[secret]".to_string(), true)
                };
                open = still;
                out
            })
            .collect()
    }

    /// The shape that matches first in `hay`: the one a scan stops at.
    fn leftmost(&self, hay: &[u8]) -> Option<&Shape> {
        self.shapes
            .iter()
            .filter_map(|s| s.re.find(hay).map(|m| (m.start(), s)))
            .min_by_key(|(start, _)| *start)
            .map(|(_, s)| s)
    }

    /// The name of an entry a refusal may show: text, up to `PATH_MAX` bytes,
    /// with no control character, and no secret shape of its own (the name
    /// would then be the value). None leaves the file unnamed.
    fn shown<'a>(&self, name: &'a [u8]) -> Option<&'a str> {
        let name = std::str::from_utf8(name).ok()?;
        (name.len() <= PATH_MAX
            && !name.is_empty()
            && !name.chars().any(|c| c.is_control() || invisible(c))
            && !self.all.is_match(name.as_bytes()))
        .then_some(name)
    }

}

/// A character that changes how a name shows without showing itself, which a
/// refusal must not echo: the bidirectional controls and marks (a right-to-left
/// override makes `gpj.txt` read `txt.jpg`), the zero-width characters, the
/// soft hyphen and the byte-order mark. These are the Unicode format
/// characters (`Cf`) a path is likeliest to carry; `char::is_control` covers C0,
/// C1 and DEL only.
fn invisible(c: char) -> bool {
    matches!(
        c as u32,
        0xAD | 0x61C | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB
    )
}

/// The first secret shape a scan of an upload found: its plain name, and the
/// file it is in when the tar's headers place it in one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundShape {
    pub shape: String,
    pub file: Option<String>,
}

impl Secrets {
    /// Scan a tar.gz upload without holding it unpacked: 1 MiB windows with an
    /// overlap, so a token split across reads is still seen. Refuses past `cap`
    /// decompressed bytes, so a gzip bomb is never expanded. The tar's entries
    /// are followed through the same windows, so the refusal can name the file
    /// the shape is in (`tar_entries`). For a client whose
    /// `uploads_secret_check` is on.
    pub fn check_targz(&self, gz: &[u8], cap: u64) -> Result<(), BrokerError> {
        self.scan(gz, cap, true).map(|_| ())
    }

    /// `check_targz` for a client whose `uploads_secret_check` is off (the
    /// default): nothing is refused for a shape. The first one found is returned for the audit,
    /// and the stream is still read to its end so the gzip and unpacked-size
    /// refusals are unchanged.
    pub fn scan_targz(&self, gz: &[u8], cap: u64) -> Result<Option<FoundShape>, BrokerError> {
        self.scan(gz, cap, false)
    }

    /// The scan behind both. With `refuse`, the first match is refused at once.
    /// Without it, the first match is remembered and the stream is read on
    /// without matching again.
    fn scan(&self, gz: &[u8], cap: u64, refuse: bool) -> Result<Option<FoundShape>, BrokerError> {
        const WIN: usize = 1 << 20;
        const OVERLAP: usize = 4096;
        let mut dec = flate2::read::MultiGzDecoder::new(gz);
        let mut buf = vec![0u8; WIN + OVERLAP];
        let (mut keep, mut total) = (0usize, 0u64);
        let mut entries = crate::tar_entries::Entries::new();
        let mut found: Option<FoundShape> = None;
        loop {
            let n = dec
                .read(&mut buf[keep..])
                .map_err(|_| BrokerError::bad("upload is not a valid gzip stream"))?;
            if n == 0 {
                return Ok(found);
            }
            total += n as u64;
            if total > cap {
                return Err(BrokerError::too_large(format!(
                    "upload unpacks to more than {cap} bytes"
                )));
            }
            let end = keep + n;
            // The window `buf[..end]` is the stream from `start`; the bytes
            // new in it, `buf[keep..end]`, go by the entries.
            let start = total - end as u64;
            entries.feed(&buf[keep..end]);
            entries.forget_before(start);
            if found.is_none() {
                if let Some(m) = self.all.find(&buf[..end]) {
                    let file = entries.file_at(start + m.start() as u64).and_then(|n| self.shown(n));
                    if refuse {
                        return Err(self.refusal(&buf[..end], "upload", file));
                    }
                    let shape = self
                        .leftmost(&buf[..end])
                        .map_or_else(|| "a secret shape".to_string(), |s| s.name.clone());
                    found = Some(FoundShape { shape, file: file.map(str::to_string) });
                }
            }
            keep = end.min(OVERLAP);
            buf.copy_within(end - keep..end, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;

    /// Fake credentials are built from pieces so no literal secret shape sits
    /// in the repo (SPEC.md).
    fn join(p: &[&str]) -> String {
        p.concat()
    }

    const CFG: &str = r#"
        db_path = ":memory:"
        [runners.host1]
        socket = "/run/hostside-runner/api.sock"
        [limits]
        clone_secs = 120
        snapshot_expiration_max_ms = 604800000
        [budgets.assistant]
        [budgets.bot]
        max_running = 2
        max_vcpus = 1
        [profiles.docs]
        allow = ["example.com", "docs.rs"]
        [profiles.narrow]
        allow = ["example.com"]
        [profiles.wild]
        allow = ["*.example.org", "Docs.RS"]
        [profiles.open]
        mode = "allow-all"
        [profiles.github]
        allow = ["github.com"]
        [profiles.deps-rust]
        allow = ["index.crates.io", "static.crates.io"]
        [clients.assistant]
        budget = "assistant"
        listen = { kind = "unix", path = "/tmp/x/assistant.sock", uid = 1 }
        persistent_allowed = true
        max_persistent = 2
        timeout_max_ms = 600000
        extend_max_ms = 60000
        profiles = ["docs", "narrow", "wild", "open"]
        [clients.bot]
        budget = "bot"
        listen = { kind = "unix", path = "/tmp/x/bot.sock", uid = "chatbot" }
        runner = "host1"
        widen = "own-profiles"
        timeout_max_ms = 60000
        extend_max_ms = 60000
        profiles = ["github", "deps-rust", "open"]
    "#;

    fn cfg() -> Config {
        Config::parse(CFG).unwrap()
    }
    fn secrets() -> Secrets {
        Secrets::new(&[]).unwrap()
    }
    fn plan(client: &str, body: Value) -> Result<CreatePlan, BrokerError> {
        plan_create(&cfg(), client, &secrets(), body.as_object().unwrap(), &[])
    }
    fn refused(client: &str, body: Value) -> &'static str {
        plan(client, body).unwrap_err().code
    }

    #[test]
    fn ids() {
        assert!(valid_id("sw-assistant-1") && valid_id("c-12") && valid_id("s-3"));
        for bad in ["", "a/b", "..", "a b", "a%2f", "é", &"x".repeat(129)] {
            assert!(!valid_id(bad), "{bad:?}");
        }
        assert!(valid_task("web") && valid_task("e2e-run-2") && valid_task(&"x".repeat(64)));
        for bad in ["", "Web", "a_b", "a b", &"x".repeat(65)] {
            assert!(!valid_task(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_paths_a_client_sends() {
        // The assistant's client sends the image's old paths literally.
        assert_eq!(guest_path("/vercel/sandbox"), "/work/sandbox");
        assert_eq!(guest_path("/vercel/sandbox/web"), "/work/sandbox/web");
        assert_eq!(guest_path("/vercel"), "/work");
        assert_eq!(guest_path("/vercel/web"), "/work/web");
        assert_eq!(guest_path("/vercelx"), "/vercelx");
        assert_eq!(guest_path("/work/notes"), "/work/notes");
        assert_eq!(guest_path("relative"), "relative");
        assert_eq!(resolve_path(None, "package.json"), "/work/sandbox/package.json");
        assert_eq!(resolve_path(None, "/etc/passwd"), "/etc/passwd");
        assert_eq!(resolve_path(Some("/vercel"), "web/package.json"), "/work/web/package.json");
        assert_eq!(resolve_path(Some("/vercel/web"), "package.json"), "/work/web/package.json");
        assert_eq!(resolve_path(Some("/work/web"), "/vercel/sandbox/x"), "/work/sandbox/x");
    }

    /// HS-87: a create names one profile or a list, judged where it judged its one: after the
    /// unknown fields and `task`, before `persistent`; the git source's host against the union.
    #[test]
    fn create_names_its_profiles() {
        let one = plan("assistant", json!({"profile": "docs"})).unwrap();
        let listed = plan("assistant", json!({"profiles": ["docs"]})).unwrap();
        assert_eq!((one.profiles.clone(), one.profile.clone()), (listed.profiles, listed.profile), "profile x is the list [x]");
        assert_eq!(one.profiles, ["docs"]);
        let two = plan("assistant", json!({"profiles": ["wild", "narrow"]})).unwrap();
        assert_eq!(two.profiles, ["narrow", "wild"], "stored sorted");
        assert_eq!(two.profile.runner_names(), (vec!["*.example.org".to_string(), "docs.rs".to_string(), "example.com".to_string()], false));
        let code = |client: &str, v: Value| plan(client, v).unwrap_err();
        assert_eq!(code("assistant", json!({"profiles": [], "x": 1})).code, "broker_refused", "an unknown field first");
        assert_eq!(code("assistant", json!({"profiles": [], "task": "NO"})).code, "broker_refused", "the task before the profiles");
        assert_eq!(code("bot", json!({"profiles": ["github", "github"], "persistent": true})).code, "broker_bad_request", "the profiles before persistent");
        assert_eq!(code("bot", json!({"profiles": ["github", "nope"], "persistent": true})).code, "broker_unknown_profile");
        assert_eq!(code("assistant", json!({"profile": "docs", "profiles": ["docs"]})).code, "broker_bad_request");
        assert!(code("assistant", json!({"profiles": ["open", "docs"]})).message.contains("stands alone"));
        // The git source's host: allowed by any member's entry; refused naming the list.
        let git = |list: Value| json!({"profiles": list, "source": {"git": {"url": "https://docs.rs/o/r"}}});
        assert!(plan("assistant", git(json!(["narrow", "wild"]))).is_ok());
        let e = code("assistant", git(json!(["narrow"])));
        assert_eq!((e.code, e.message.ends_with("profile narrow doesn't allow docs.rs")), ("broker_refused", true), "{}", e.message);
        let e = code("assistant", json!({"profiles": ["narrow", "wild"], "source": {"git": {"url": "https://gitlab.com/o/r"}}}));
        assert!(e.message.ends_with("profile narrow+wild doesn't allow gitlab.com"), "{}", e.message);
    }

    #[test]
    fn create_forces_and_clamps() {
        let body = json!({"task": "web", "vcpus": 9, "timeout_ms": 99_999_999, "profile": "docs"});
        let p = plan("assistant", body).unwrap();
        assert_eq!((p.task.as_deref(), p.vcpus, p.persistent), (Some("web"), 2, false));
        assert_eq!(p.timeout_ms, Length::Ms(600_000), "clamped to timeout_max_ms");
        assert_eq!((p.mem_mb, p.disk_mb), (512, 2048), "the defaults (512 MiB of memory since 2026-12-06)");
        assert_eq!(p.profile, cfg().clients["assistant"].profile("docs").unwrap());
        assert!(p.source_git.is_none() && p.source_from.is_none());
        let p = plan("assistant", json!({})).unwrap();
        assert_eq!(p.timeout_ms, Length::Ms(300_000));
        assert_eq!((p.profiles, p.profile), (vec!["deny-all".to_string()], Profile::DenyAll));
        assert_eq!(p.env.len(), 0);
        let p = plan("bot", json!({"vcpus": 2})).unwrap();
        assert_eq!(p.vcpus, 1, "the bot group's cap here is 1");
        let p = plan("assistant", json!({"mem_mb": 512, "disk_mb": 100, "env": {"CI": "1"}})).unwrap();
        assert_eq!((p.mem_mb, p.disk_mb), (512, 100));
        assert_eq!(p.env["CI"], "1");
    }

    #[test]
    fn timeout_default_override_and_explicit_clamp() {
        let c = Config::parse(&CFG.replace(
            "timeout_max_ms = 600000",
            "timeout_max_ms = 600000\n        timeout_default_ms = 480000",
        ))
        .unwrap();
        let omitted = plan_create(&c, "assistant", &secrets(), json!({}).as_object().unwrap(), &[]).unwrap();
        assert_eq!(omitted.timeout_ms, Length::Ms(480_000), "uses client timeout_default_ms when omitted");

        let explicit = plan_create(
            &c,
            "assistant",
            &secrets(),
            json!({"timeout_ms": 120_000}).as_object().unwrap(),
            &[],
        )
        .unwrap();
        assert_eq!(explicit.timeout_ms, Length::Ms(120_000), "explicit timeout_ms overrides default");

        let clamped = plan_create(
            &c,
            "assistant",
            &secrets(),
            json!({"timeout_ms": 9_999_999}).as_object().unwrap(),
            &[],
        )
        .unwrap();
        assert_eq!(clamped.timeout_ms, Length::Ms(600_000), "explicit timeout_ms still clamps to timeout_max_ms");
    }

    #[test]
    fn sizes_over_the_cap_are_refused() {
        for (client, body, word) in [
            ("assistant", json!({"mem_mb": 1025}), "mem"),
            ("assistant", json!({"disk_mb": 4097}), "disk"),
        ] {
            let e = plan(client, body.clone()).unwrap_err();
            assert_eq!((e.code, e.cap.map(|c| c.0)), ("broker_quota", Some(word)), "{body}");
        }
        assert_eq!(refused("assistant", json!({"mem_mb": 0})), "broker_bad_request");
        assert_eq!(refused("assistant", json!({"disk_mb": "big"})), "broker_bad_request");
    }

    #[test]
    fn the_sizes_go_by_either_name_and_never_by_both() {
        // `mem_mib` and `disk_mib` are the names since 2026-12-06; `_mb` is the
        // old one, kept for now. One field, however it is named.
        for (old, new, over_by) in [("mem_mb", "mem_mib", 1025), ("disk_mb", "disk_mib", 4097)] {
            let (o, n) = (
                plan("assistant", json!({old: 512})).unwrap(),
                plan("assistant", json!({new: 512})).unwrap(),
            );
            assert_eq!((o.mem_mb, o.disk_mb), (n.mem_mb, n.disk_mb), "{old} and {new}");
            let named = if new == "mem_mib" { n.mem_mb } else { n.disk_mb };
            assert_eq!(named, 512, "{new} is taken");
            let both = plan("assistant", json!({old: 512, new: 512})).unwrap_err();
            assert_eq!(both.code, "broker_bad_request", "{old} with {new}");
            assert!(
                both.message.contains(&format!("{old} and {new} are the same field: give one of them")),
                "{}",
                both.message
            );
            assert_eq!(refused("assistant", json!({new: 0})), "broker_bad_request");
            assert_eq!(refused("assistant", json!({new: "big"})), "broker_bad_request");
            let over = plan("assistant", json!({new: over_by})).unwrap_err();
            assert_eq!(over.code, "broker_quota", "{new}: still refused over the cap");
            assert!(
                over.message.contains(&format!("'s {new}_max (")),
                "the cap is named by its new name: {}",
                over.message
            );
        }
    }

    #[test]
    fn create_persistence_and_sources() {
        let p = plan("assistant", json!({"persistent": true, "snapshot_expiry_ms": 99 * 86_400_000u64})).unwrap();
        assert_eq!(p.snapshot_expiry_ms, 7 * 86_400_000, "clamped to 7 days");
        // The default max is 0: no expiry at all. An omitted
        // `snapshot_expiry_ms` stores none; an explicit one is kept as asked.
        let cfg = Config::parse(&CFG.replace("snapshot_expiration_max_ms = 604800000\n", "")).unwrap();
        let p = plan_create(&cfg, "assistant", &secrets(), json!({"persistent": true}).as_object().unwrap(), &[]).unwrap();
        assert_eq!(p.snapshot_expiry_ms, 0, "no expiry by default");
        let p = plan_create(&cfg, "assistant", &secrets(), json!({"persistent": true, "snapshot_expiry_ms": 99 * 86_400_000u64}).as_object().unwrap(), &[]).unwrap();
        assert_eq!(p.snapshot_expiry_ms, 99 * 86_400_000, "an explicit one is not clamped to 0");
        let git = json!({"profile": "open", "source": {"git": {"url": "https://github.com/o/r", "depth": 3, "revision": "main"}}});
        let p = plan("assistant", git).unwrap();
        let g = p.source_git.as_ref().unwrap();
        assert_eq!((g.url.as_str(), g.depth, g.revision.as_deref()), ("https://github.com/o/r", 3, Some("main")));
        assert_eq!(
            g.argv("/work/sandbox"),
            vec!["git", "clone", "--depth", "3", "--no-recurse-submodules", "--branch", "main", "--", "https://github.com/o/r", "/work/sandbox"]
        );
        let p = plan("bot", json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/r"}}})).unwrap();
        assert_eq!(p.source_git.unwrap().argv("/work/sandbox")[3], "1", "depth 1 by default");
        let p = plan("assistant", json!({"source": {"from": "sw-assistant-3"}})).unwrap();
        assert_eq!(p.source_from.as_deref(), Some("sw-assistant-3"));
        assert!(p.source_git.is_none());
    }

    /// HS-125: a revision that is a full commit id is not a `clone --branch`: the guest makes
    /// the repository in four steps. A branch or a tag whose name is 40 hex digits is taken
    /// as the id (git's own answer comes back when no commit has it); anything shorter that
    /// looks like a short id is a name, cloned as one, and only a failed clone says a full id
    /// works.
    #[test]
    fn a_commit_id_is_fetched_in_four_steps_and_a_short_one_is_a_name() {
        const ID: &str = "0123456789abcdef0123456789abcdef01234567";
        const ID256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let git = |rev: &str, depth: Value| json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/r", "revision": rev, "depth": depth}}});
        let upper = ID.to_uppercase();
        for (id, depth, init) in [
            (ID, json!(3), vec!["git", "-C", "/work/sandbox", "init"]),
            (ID256, json!(1), vec!["git", "-C", "/work/sandbox", "init", "--object-format", "sha256"]),
            (upper.as_str(), json!(2), vec!["git", "-C", "/work/sandbox", "init"]),
        ] {
            let g = plan("bot", git(id, depth.clone())).unwrap().source_git.unwrap();
            assert_eq!(g.commit_id(), Some(id));
            let depth = depth.to_string();
            assert_eq!(
                g.steps("/work/sandbox"),
                vec![
                    init,
                    vec!["git", "-C", "/work/sandbox", "remote", "add", "--", "origin", "https://github.com/o/r"],
                    vec!["git", "-C", "/work/sandbox", "fetch", "--depth", &depth, "--no-recurse-submodules", "--", "origin", id],
                    vec!["git", "-C", "/work/sandbox", "switch", "--detach", "--", id],
                ],
                "{id}"
            );
        }
        let (long39, long63, long65) = ("f".repeat(39), "f".repeat(63), "f".repeat(65));
        for name in ["main", "v1.0", "release/1.2", "55b4163", "20261214", "deadbeef", "abc", "cafe", "123456789012345678901234567890123456789", long65.as_str()] {
            let g = plan("bot", git(name, json!(2))).unwrap().source_git.unwrap();
            assert_eq!(g.commit_id(), None, "{name}: a name");
            assert_eq!(g.steps("/work/sandbox").len(), 1, "{name}: one step, the clone");
            assert_eq!(g.argv("/work/sandbox")[6], name, "sent as `--branch`");
        }
        // The shape rule comes first: a full id passes it, as a name does.
        for bad in ["", "a b", "a\tb", "a:b", "x.y~", &"x".repeat(201)] {
            assert_eq!(refused("bot", git(bad, json!(1))), "broker_bad_request", "{bad:?}");
        }
        // What a failed clone says of a revision that looks like a short id: a full id works.
        const HINT: &str = "source.git.revision looks like an abbreviated commit id, which git cannot fetch: give the commit's full id (40 hex digits, or 64 in a sha256 repository), or a branch or a tag by its name";
        for short in ["55b4163", "20261214", "dead", "DEADBEEF", long39.as_str(), long63.as_str()] {
            assert_eq!(abbreviated_hint(short), Some(HINT), "{short}");
        }
        for not in ["abc", "v1.0", "main", "release/1.2", "deadbeef-dead", ID, ID256, "", long65.as_str()] {
            assert_eq!(abbreviated_hint(not), None, "{not}");
        }
    }

    #[test]
    fn git_sources_come_from_a_host_the_profile_allows() {
        let git =
            |profile: &str, url: &str| json!({"profile": profile, "source": {"git": {"url": url}}});
        for (client, profile, url) in [
            ("bot", "github", "https://github.com/o/r"),
            ("bot", "github", "https://GitHub.COM/o/r.git"),
            ("bot", "github", "https://github.com?x=1"),
            ("assistant", "open", "https://anything.example/o/r"),
            ("assistant", "open", "https://dev.azure.com/o/r"),
            ("assistant", "open", "https://my-git.example.com/o/r"),
            ("assistant", "wild", "https://git.example.org/o/r"),
            ("assistant", "wild", "https://a.b.example.org/o/r"),
            ("assistant", "wild", "https://docs.rs/o/r"),
        ] {
            let p = plan(client, git(profile, url));
            assert!(p.is_ok(), "{client} {profile} {url}: {p:?}");
            assert_eq!(p.unwrap().source_git.unwrap().url, url, "sent as given");
        }
        for (client, profile, url) in [
            ("assistant", "deny-all", "https://github.com/o/r"),
            ("bot", "deny-all", "https://github.com/o/r"),
            ("bot", "github", "https://gist.github.com/o/r"),
            ("bot", "github", "https://github.com.evil.example/o/r"),
            ("bot", "github", "https://gitlab.com/o/r"),
            ("assistant", "narrow", "https://docs.rs/o/r"),
            ("assistant", "wild", "https://example.org/o/r"),
            ("assistant", "wild", "https://badexample.org/o/r"),
            ("bot", "github", "https://github.com:443/o/r"),
            ("bot", "github", "https://github.com./o/r"),
            ("bot", "github", "https://github..com/o/r"),
            ("bot", "github", "https://github%2ecom/o/r"),
            ("bot", "github", "https://github.com\\.evil.example/o/r"),
            ("assistant", "open", "https://[::1]/o/r"),
            ("assistant", "open", "https://192.0.2.4/o/r"),
            ("assistant", "open", "https://192.0.2.7/o/r"),
            ("assistant", "open", "https://127.1/o/r"),
            ("assistant", "open", "https://1.2.3/o/r"),
            ("assistant", "open", "https://0177.0.0.1/o/r"),
            ("assistant", "open", "https://0x7f.0.0.1/o/r"),
            ("assistant", "open", "https://0x7f000001/o/r"),
            ("assistant", "open", "https://2130706433/o/r"),
            ("assistant", "open", "https://host:8080/o/r"),
            ("assistant", "open", "https://under_score.example/o/r"),
        ] {
            let e = plan(client, git(profile, url)).unwrap_err();
            assert_eq!(e.code, "broker_refused", "{client} {profile} {url}");
        }
        let e = plan("bot", git("github", "https://gitlab.com/o/r")).unwrap_err();
        assert_eq!(
            e.message,
            "a git source must come from a host the create profile allows; \
             profile github doesn't allow gitlab.com"
        );
    }

    #[test]
    fn git_source_decodes_valid_percent_escapes_and_checks_secrets() {
        let secret = join(&["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]);
        // Legitimate percent-encoded repository paths are accepted and kept verbatim.
        for (client, profile, url) in [
            ("bot", "github", "https://github.com/org/my%20repo"),
            ("assistant", "open", "https://dev.azure.com/org/My%20Project/_git/repo"),
            ("bot", "github", "https://github.com/org/c%2B%2B"),
            ("bot", "github", "https://github.com/org/caf%C3%A9"),
        ] {
            let p = plan(client, json!({"profile": profile, "source": {"git": {"url": url}}}));
            assert!(p.is_ok(), "{url}: {p:?}");
            assert_eq!(p.unwrap().source_git.unwrap().url, url);
        }
        // Malformed percent-escapes and decoded control/non-space-whitespace chars are refused
        // with a message naming the reason.
        for (url, needle) in [
            ("https://github.com/o/r%", "percent"),
            ("https://github.com/o/r%2", "percent"),
            ("https://github.com/o/r%ZZ", "percent"),
            ("https://github.com/o/r%+1", "percent"),
            ("https://github.com/o/r%00", "control"),
            ("https://github.com/o/r%09", "control"),
            ("https://github.com/o/r%0a", "control"),
            ("https://github.com/o/r%0D", "control"),
            ("https://github.com/o/r%7f", "control"),
            ("https://github.com/o/r%C2%85", "control"),
            ("https://github.com/o/r%C2%A0", "whitespace"),
        ] {
            let e = plan("bot", json!({"profile": "github", "source": {"git": {"url": url}}})).unwrap_err();
            assert_eq!(e.code, "broker_refused", "{url}");
            assert!(e.message.contains(needle), "{url}: {}", e.message);
        }
        // Raw unencoded spaces and percent-encoding in the authority stay refused.
        for url in ["https://github.com/org/my repo", "https://github%2ecom/o/r"] {
            assert_eq!(refused("bot", json!({"profile": "github", "source": {"git": {"url": url}}})), "broker_refused", "{url}");
        }
        // Percent-encoded secrets and raw secrets are refused as broker_secret (including for trusted clients).
        for url in [
            format!("https://github.com/o/{}", secret.replace('_', "%5F")),
            format!("https://github.com/o/r?token%3D{}%20x", secret.replace('_', "%5F")),
            format!("https://github.com/o/my%20repo?token={secret}"),
        ] {
            assert_eq!(refused("bot", json!({"profile": "github", "source": {"git": {"url": url}}})), "broker_secret", "{url}");
        }
        assert_eq!(refused("bot", json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/r", "revision": secret}}})), "broker_secret");
    }

    #[test]
    fn create_refusals() {
        let ghp = join(&["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]);
        let cases = [
            ("assistant", json!({"tags": {"owner": "bot"}}), "broker_refused"),
            ("assistant", json!({"networkPolicy": {"mode": "deny-all"}}), "broker_refused"),
            ("assistant", json!({"ports": [3000]}), "broker_refused"),
            ("assistant", json!({"name": "Mine"}), "broker_bad_request"),
            ("assistant", json!({"task": "Not OK"}), "broker_refused"),
            ("assistant", json!({"runner": "elsewhere"}), "broker_refused"),
            ("bot", json!({"persistent": true}), "broker_refused"),
            ("assistant", json!({"persistent": true, "env": {"A": "b"}}), "broker_refused"),
            ("assistant", json!({"snapshot_expiry_ms": 1000}), "broker_refused"),
            ("assistant", json!({"source": {"tarball": {"url": "https://x/y.tgz"}}}), "broker_refused"),
            ("assistant", json!({"source": {"git": {"url": "https://u:p@github.com/x/y"}}}), "broker_refused"),
            ("assistant", json!({"source": {"git": {"url": "https://github.com/x/y", "password": "p"}}}), "broker_refused"),
            ("assistant", json!({"source": {"git": {"url": "git@github.com:x/y"}}}), "broker_refused"),
            ("assistant", json!({"source": {"from": "x", "git": {}}}), "broker_refused"),
            ("assistant", json!({"profile": "nope"}), "broker_unknown_profile"),
            ("bot", json!({"profile": "docs"}), "broker_unknown_profile"),
            ("assistant", json!({"env": {"K": ghp}}), "broker_secret"),
            ("assistant", json!({"vcpus": 0}), "broker_bad_request"),
            ("assistant", json!({"timeout_ms": "soon"}), "broker_bad_request"),
            ("assistant", json!({"env": {"A B": "x"}}), "broker_bad_request"),
        ];
        for (client, body, code) in cases {
            assert_eq!(refused(client, body.clone()), code, "{body}");
        }
    }

    #[test]
    fn commands() {
        let c = cfg();
        let a = &c.clients["assistant"];
        let m = |v: Value| v.as_object().unwrap().clone();
        let p = plan_command(a, &secrets(), &m(json!({"command": "npm", "args": ["ci"], "timeout_ms": 9_999_999}))).unwrap();
        assert_eq!(p.argv, vec!["npm", "ci"]);
        assert!(p.cwd.is_none() && !p.sudo && !p.detach && p.env.is_empty());
        assert_eq!(p.timeout_ms, Some(600_000), "clamped to timeout_max_ms");
        let p = plan_command(a, &secrets(), &m(json!({"command": "sleep", "args": ["9"], "detach": true, "cwd": "/vercel", "sudo": true, "env": {"A": "b"}}))).unwrap();
        assert_eq!(p.cwd.as_deref(), Some("/work"), "/vercel is the workspace now");
        assert!(p.detach && p.sudo);
        assert_eq!(p.env["A"], "b");
        assert_eq!(p.timeout_ms, None);
        let bearer = join(&["Authorization: Bea", "rer ", "abcdefghijklmnopqrstuvwxyz0123"]);
        for (body, code) in [
            (json!({"args": ["x"]}), "broker_bad_request"),
            (json!({"command": "x", "wait": true}), "broker_refused"),
            (json!({"command": "x", "cwd": "/a\tb"}), "broker_bad_request"),
            (json!({"command": "x", "cwd": "relative"}), "broker_bad_request"),
            (json!({"command": "curl", "args": ["-H", bearer]}), "broker_secret"),
            (json!({"command": "x", "args": [1]}), "broker_bad_request"),
            // The in-guest user split was withdrawn (proposal 0004, H-14): no `user` field.
            (json!({"command": "x", "user": "daemon"}), "broker_refused"),
        ] {
            assert_eq!(plan_command(a, &secrets(), &m(body.clone())).unwrap_err().code, code, "{body}");
        }
    }

    /// The same cases as the assistant's client tests, built the same way.
    fn shaped() -> Vec<String> {
        vec![
            join(&["-----BEGIN OPENSSH ", "PRIVATE KEY-----\nb3BlbnNzaGE9\n-----END OPENSSH PRIVATE KEY-----"]),
            join(&["gl", "sa_", "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z", "_", "0a1b2c3d"]),
            join(&["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]),
            join(&["github", "_pat_", "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP"]),
            join(&["sk", "-or-v1-", &"0123456789abcdef".repeat(4)]),
            join(&["tsk", "ey-", "kABCDEF1CNTRL-abcdefghijklmnop"]),
            join(&["xo", "xb-", "1234567890-abcdefghij"]),
            join(&["AK", "IA", "IOSFODNN7EXAMPLE"]),
            join(&["t", "k_", "abcdefghijklmnopqrstuvwxyz012"]),
            join(&["ey", "JhbGciOiJIUzI1NiJ9", ".", "ey", "JzdWIiOiIxMjM0NTYifQ", ".", "SflKxwRJSMeKKF2QT4fw"]),
            join(&["Authorization: Bea", "rer ", "abcdefghijklmnopqrstuvwxyz0123"]),
            join(&["postgres://", "assistant:", "hunter2hunter2", "@db.internal:5432/x"]),
            join(&["https://", "0123456789abcdef0123456789abcdef", "@o1.ingest.sentry.io/2"]),
            join(&["sb", "k_", &"A".repeat(43)]),
        ]
    }

    #[test]
    fn redact_writes_a_private_keys_whole_block() {
        let s = secrets();
        let begin = join(&["-----BEGIN OPENSSH ", "PRIVATE KEY-----"]);
        let end = join(&["-----END OPENSSH ", "PRIVATE KEY-----"]);
        // With an END line: the header, the body and the END line go; what follows stays.
        let one = format!("a {begin}\nQUJDREVGRw==\nBODY2\n{end}\nafter");
        assert_eq!(s.redact(&one), "a [secret]\nafter");
        // Without one: to the end of the argument.
        assert_eq!(s.redact(&format!("x {begin}\nQUJDREVGRw==\nBODY2")), "x [secret]");
        // Two keys in one argument, each to its own END.
        let two = format!("{begin}\nAAAA\n{end}\nmid\n{begin}\nBBBB\n{end}");
        assert_eq!(s.redact(&two), "[secret]\nmid\n[secret]");
        // An END line of another kind of block is not this key's.
        let other = format!("{begin}\nAAAA\n-----END CERTIFICATE-----\nZZZZ\n{end}!");
        assert_eq!(s.redact(&other), "[secret]");
        // A block split over arguments (whole-change review r3, finding 3): every argument from
        // the header to the one with the END line, and what follows that line is judged anew.
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            s.redact_argv(&v(&["printf", "%s\\n", &begin, "BODYSPLITA", &end, "after"])),
            v(&["printf", "%s\\n", "[secret]", "[secret]", "[secret]", "after"])
        );
        assert_eq!(s.redact_argv(&v(&["x", &format!("a {begin}\nAAAA"), "BBBB", &format!("CCCC\n{end}\ntail")])), v(&["x", "a [secret]", "[secret]", "[secret]\ntail"]));
        // Without an END line: to the last argument.
        assert_eq!(s.redact_argv(&v(&[&begin, "AAAA", "BBBB"])), v(&["[secret]", "[secret]", "[secret]"]));
        // A whole block in one argument leaves the next alone; a token after a split block's END is still caught.
        let tok0 = join(&["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]);
        assert_eq!(s.redact_argv(&v(&[&format!("{begin}\nAAAA\n{end}"), "plain"])), v(&["[secret]", "plain"]));
        assert_eq!(s.redact_argv(&v(&[&begin, &format!("{end}\n{tok0}")])), v(&["[secret]", "[secret]\n[secret]"]));
        // Ordinary shapes still go span by span.
        let tok = join(&["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]);
        assert_eq!(s.redact(&format!("echo {tok} done")), "echo [secret] done");
        assert_eq!(s.redact("nothing here"), "nothing here");
    }

    #[test]
    fn secret_shapes() {
        let s = secrets();
        for h in shaped() {
            assert_eq!(s.check(h.as_bytes(), "args").unwrap_err().code, "broker_secret", "{h}");
        }
        // The assistant's ordinary report, and the words for secrets, are not secrets.
        let misses = [
            "grep -r \"sk-\" .",
            "task-scheduler-is-a-long-hyphenated-word-with-many-parts",
            "The Bearer token for the Editor service account was never in question",
            "Image pinned by digest sha256:df27a780c1e5b4d2a9f8e7d6c5b4a3928170f6e5d4c3b2a1908f7e6d5c4b3a29.",
            "The private key lives in /etc/assistant/eyes/. ssh://git@github.com:22/example-org/assistant.git",
            "curl -H \"Authorization: Bearer $TOKEN\" http://203.0.113.7:8091/-/",
            "-----BEGIN PUBLIC KEY-----",
            "npm ci --prefer-offline && git clone --depth 1 https://github.com/x/y",
        ];
        for m in misses {
            assert!(s.check(m.as_bytes(), "args").is_ok(), "{m}");
        }
        let extra = Secrets::new(&[r"vcp_[A-Za-z0-9]{20}".into()]).unwrap();
        assert!(extra.check(join(&["vc", "p_abcdefghijABCDEFGHIJ"]).as_bytes(), "env").is_err());
    }

    /// `assistant` may carry a key-shaped value under `ANTHROPIC_API_KEY` in a
    /// command's env; `bot` may not.
    fn cfg_allow() -> Config {
        Config::parse(&CFG.replace(
            "max_persistent = 2",
            "max_persistent = 2\n        secret_env_allow = [\"ANTHROPIC_API_KEY\", \"_X9\"]",
        ))
        .unwrap()
    }

    #[test]
    fn secret_env_allow_exempts_one_commands_env_value_by_name() {
        let c = cfg_allow();
        let (assistant, bot) = (&c.clients["assistant"], &c.clients["bot"]);
        let s = secrets();
        let m = |v: Value| v.as_object().unwrap().clone();
        let key = join(&["sk", "-ant-api03-", &"Ab1".repeat(12)]);
        let ghp = join(&["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]);
        let run = |a: &ClientCfg, body: Value| plan_command(a, &s, &m(body));
        // Accepted for the client that lists the name, and recorded by name.
        let p = run(assistant, json!({"command": "agent", "env": {"ANTHROPIC_API_KEY": key, "OTHER": "plain"}})).unwrap();
        assert_eq!(p.env["ANTHROPIC_API_KEY"], key, "the value is passed on as it is");
        assert_eq!(p.secret_env_used, vec!["ANTHROPIC_API_KEY"]);
        // A listed name with an ordinary value is not recorded as an exemption.
        let p = run(assistant, json!({"command": "agent", "env": {"ANTHROPIC_API_KEY": "plain"}})).unwrap();
        assert!(p.secret_env_used.is_empty());
        // Refused for another client, another name (case-sensitive), and in
        // args, the command string and a create's env.
        for (a, body) in [
            (bot, json!({"command": "agent", "env": {"ANTHROPIC_API_KEY": key}})),
            (assistant, json!({"command": "agent", "env": {"anthropic_api_key": key}})),
            (assistant, json!({"command": "agent", "env": {"OTHER": key}})),
            (assistant, json!({"command": "agent", "env": {"ANTHROPIC_API_KEY": key, "OTHER": ghp}})),
            (assistant, json!({"command": "agent", "args": [key]})),
            (assistant, json!({"command": key})),
        ] {
            assert_eq!(run(a, body.clone()).unwrap_err().code, "broker_secret", "{body}");
        }
        for client in ["assistant", "bot"] {
            let body = json!({"env": {"ANTHROPIC_API_KEY": key}});
            let e = plan_create(&c, client, &s, body.as_object().unwrap(), &[]).unwrap_err();
            assert_eq!(e.code, "broker_secret", "{client}");
        }
        // The persistent-sandbox refusal of a create's env is untouched.
        let body = json!({"persistent": true, "env": {"ANTHROPIC_API_KEY": "plain"}});
        assert_eq!(plan_create(&c, "assistant", &s, body.as_object().unwrap(), &[]).unwrap_err().code, "broker_refused");
        // An upload is checked whoever the client is.
        assert_eq!(s.check_targz(&gz(key.as_bytes()), 1 << 20).unwrap_err().code, "broker_secret");
        // No message holds a value.
        let e = run(bot, json!({"command": "agent", "env": {"ANTHROPIC_API_KEY": key}})).unwrap_err();
        assert!(!e.message.contains(&key) && !format!("{e:?}").contains(&key));
    }

    #[test]
    fn secret_env_allow_is_off_unless_listed() {
        // `cfg()` lists nothing: today's behaviour, for any name.
        let c = cfg();
        let key = join(&["sk", "-ant-api03-", &"Ab1".repeat(12)]);
        let body = json!({"command": "agent", "env": {"ANTHROPIC_API_KEY": key}});
        let e = plan_command(&c.clients["assistant"], &secrets(), body.as_object().unwrap()).unwrap_err();
        assert_eq!(e.code, "broker_secret");
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn targz_scan() {
        let s = secrets();
        assert!(s.check_targz(&gz(b"just a readme\n"), 1 << 20).is_ok());
        // A secret straddling the 1 MiB window boundary is still caught.
        let mut big = vec![b'a'; (1 << 20) - 10];
        big.push(b' ');
        big.extend_from_slice(join(&["AK", "IA", "IOSFODNN7EXAMPLE "]).as_bytes());
        assert_eq!(s.check_targz(&gz(&big), 4 << 20).unwrap_err().code, "broker_secret");
        // A gzip bomb is refused at the decompressed cap, not expanded.
        assert_eq!(s.check_targz(&gz(&vec![0u8; 3000]), 2048).unwrap_err().code, "broker_too_large");
        assert_eq!(s.check_targz(b"not gzip", 1 << 20).unwrap_err().code, "broker_bad_request");
    }

    /// A tar.gz as the `tar` crate writes one (the guest agent's own reader's
    /// crate): a GNU header per entry, a GNU long-name entry for a name over
    /// 100 bytes.
    fn tree(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut t = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        for (name, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(1_794_178_000);
            h.set_cksum();
            t.append_data(&mut h, name, *data).unwrap();
        }
        t.into_inner().unwrap().finish().unwrap()
    }

    const REFUSED: &str = "; refused (nothing was stripped)";

    #[test]
    fn an_upload_refusal_names_the_file_and_the_shape() {
        let s = secrets();
        let ghp = join(&["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]);
        // A file nested in a directory: the path as the archive has it, and the
        // shape's plain name. Never a byte of the value.
        let t = tree(&[
            ("package.json", &b"{}\n"[..]),
            ("src", &b""[..]),
            ("src/config.json", format!("{{\"token\": \"{ghp}\"}}\n").as_bytes()),
            ("README.md", &b"fine\n"[..]),
        ]);
        let e = s.check_targz(&t, 1 << 20).unwrap_err();
        assert_eq!(e.code, "broker_secret");
        assert_eq!(
            e.message,
            format!("upload contains a known secret shape (a GitHub token) in src/config.json{REFUSED}")
        );
        assert!(!e.message.contains(&ghp) && !format!("{e:?}").contains(&ghp), "the value");
        // The first matching file, in the archive's order.
        let t = tree(&[("b.json", ghp.as_bytes()), ("a.json", ghp.as_bytes())]);
        assert!(s.check_targz(&t, 1 << 20).unwrap_err().message.contains("(a GitHub token) in b.json"));
        // A name over 100 bytes, which the crate stores in a GNU long-name entry.
        let long = format!("src/{}/config.json", "x".repeat(120));
        let t = tree(&[(long.as_str(), ghp.as_bytes())]);
        assert!(s.check_targz(&t, 1 << 20).unwrap_err().message.contains(&format!("(a GitHub token) in {long}")));
        // A file over the scan's 1 MiB window: its match is some windows in,
        // and still placed in the file.
        let mut big = vec![b'a'; (2 << 20) + 300_000];
        big.extend_from_slice(join(&[" key=gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n"]).as_bytes());
        big.extend_from_slice(&vec![b'z'; 700_000]);
        let t = tree(&[("first.txt", &b"{}\n"[..]), ("src/big.log", &big)]);
        let e = s.check_targz(&t, 8 << 20).unwrap_err();
        assert!(e.message.contains("(a GitHub token) in src/big.log"), "{}", e.message);
        assert!(!e.message.contains(&ghp));
        // A match cut by where one read of the stream ends and the next begins
        // is still placed in its file. A read ends where the decoder stops, so
        // the match is put around both ends a full first read can have: 1 MiB,
        // and 1 MiB plus the 4 KiB overlap. `first.txt` takes two 512-byte
        // blocks and `src/edge.log`'s header a third: its data starts 1536 in.
        for edge in [1usize << 20, (1 << 20) + 4096] {
            for d in [-30i64, -10, -1, 0, 1, 10] {
                let mut f = vec![b'a'; (edge as i64 + d - 1536) as usize];
                f.extend_from_slice(join(&[" gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n"]).as_bytes());
                f.extend_from_slice(&[b'z'; 9000]);
                let t = tree(&[("first.txt", &b"{}\n"[..]), ("src/edge.log", &f)]);
                let e = s.check_targz(&t, 8 << 20).unwrap_err();
                assert!(e.message.contains("(a GitHub token) in src/edge.log"), "{edge} {d}: {}", e.message);
            }
        }
        // Each shape, by its name. `shaped()` is the assistant client's own list
        // (its order differs from `SHAPES`, and it has no `eyJrIjoi` case).
        let values = shaped();
        let mut cases: Vec<(String, &str)> = [
            (0, "a private key"),
            (1, "a GLM API key"),
            (2, "a GitHub token"),
            (3, "a GitHub token"),
            (4, "an API key"),
            (5, "a Tailscale key"),
            (6, "a Slack token"),
            (7, "an AWS key"),
            (8, "an access token"),
            (9, "a JWT"),
            (10, "a bearer token"),
            (11, "credentials in a URL"),
            (12, "credentials in a URL"),
            (13, "a broker token"),
        ]
        .into_iter()
        .map(|(i, name)| (values[i].clone(), name))
        .collect();
        cases.push((join(&["ey", "JrIjoi", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]), "an encoded JSON token"));
        for (value, name) in cases {
            let t = tree(&[("f", value.as_bytes())]);
            let e = s.check_targz(&t, 1 << 20).unwrap_err();
            assert!(e.message.contains(&format!("({name}) in f;")), "{name}: {}", e.message);
            assert!(!e.message.contains(&value), "{name}: the value");
        }
        // An operator's own pattern.
        let extra = Secrets::new(&[r"vcp_[A-Za-z0-9]{20}".into()]).unwrap();
        let t = tree(&[("f", join(&["vc", "p_abcdefghijABCDEFGHIJ"]).as_bytes())]);
        assert!(extra.check_targz(&t, 1 << 20).unwrap_err().message.contains("(a pattern from secret_patterns_extra) in f;"));
        // Env and args name the shape too; never the value.
        let e = s.check(ghp.as_bytes(), "args").unwrap_err();
        assert_eq!(e.message, format!("args contains a known secret shape (a GitHub token){REFUSED}"));
    }

    #[test]
    fn an_upload_refusal_without_a_file_names_the_shape_alone() {
        let s = secrets();
        let aws = join(&["AK", "IA", "IOSFODNN7EXAMPLE "]);
        // Not a tar: the bytes are scanned as they are, and no file is named.
        let e = s.check_targz(&gz(format!("aws={aws}").as_bytes()), 1 << 20).unwrap_err();
        assert_eq!(e.code, "broker_secret");
        assert_eq!(e.message, format!("upload contains a known secret shape (an AWS key){REFUSED}"));
        // A shape in an entry's own header (its name), not its data: the file
        // is not named, as the name would be the value.
        let mut t = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(3);
        h.set_mode(0o644);
        h.set_mtime(1_794_178_000);
        t.append_data(&mut h, aws.trim_end(), &b"{}\n"[..]).unwrap();
        let e = s.check_targz(&gz(&t.into_inner().unwrap()), 1 << 20).unwrap_err();
        assert_eq!(e.message, format!("upload contains a known secret shape (an AWS key){REFUSED}"));
        assert!(!e.message.contains("AK"), "{}", e.message);
        // A name that is not text, has a control character or is itself too
        // long to show is left out too.
        for name in ["a\nb", "\u{7f}", &"d".repeat(2000)] {
            let mut t = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(aws.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(1_794_178_000);
            t.append_data(&mut h, name, aws.as_bytes()).unwrap();
            let e = s.check_targz(&gz(&t.into_inner().unwrap()), 1 << 20).unwrap_err();
            assert_eq!(e.message, format!("upload contains a known secret shape (an AWS key){REFUSED}"), "{name:?}");
        }
        // Nor is one with a character that changes how it shows without
        // showing itself (built from its number: no such character sits in
        // the repo). A visible non-ASCII name is still shown.
        let one = |name: &str| {
            let mut t = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(aws.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(1_794_178_000);
            t.append_data(&mut h, name, aws.as_bytes()).unwrap();
            s.check_targz(&gz(&t.into_inner().unwrap()), 1 << 20).unwrap_err().message.clone()
        };
        for c in [0x202E, 0x200B, 0x2066, 0xFEFF, 0xAD, 0x61C] {
            let name = format!("src/a{}b.txt", char::from_u32(c).unwrap());
            assert_eq!(one(&name), format!("upload contains a known secret shape (an AWS key){REFUSED}"), "{c:#x}");
        }
        assert!(one("src/naïve.json").contains("(an AWS key) in src/naïve.json"));
        // After the archive's end block nothing is a file.
        let mut raw = tree(&[("f", &b"{}\n"[..])]);
        raw.extend_from_slice(aws.as_bytes());
        let e = s.check_targz(&gz(&raw), 1 << 20).unwrap_err();
        assert_eq!(e.message, format!("upload contains a known secret shape (an AWS key){REFUSED}"));
        // A tar.gz with no shape is taken, as before.
        assert!(s.check_targz(&tree(&[("src/config.json", &b"{}\n"[..])]), 1 << 20).is_ok());
    }

    #[test]
    fn scan_targz_finds_the_first_shape_and_names_its_file() {
        let s = secrets();
        let ghp = join(&["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]);
        // A clean tar: nothing found.
        assert_eq!(s.scan_targz(&tree(&[("README.md", &b"fine\n"[..])]), 1 << 20).unwrap(), None);
        // A shape in a named file: its plain name, the same one the refusal uses.
        let t = tree(&[("package.json", &b"{}\n"[..]), ("src/config.json", format!("{{\"token\": \"{ghp}\"}}\n").as_bytes())]);
        assert_eq!(
            s.scan_targz(&t, 1 << 20).unwrap(),
            Some(FoundShape { shape: "a GitHub token".into(), file: Some("src/config.json".into()) })
        );
        // Not a tar: the shape is found, and no file is named.
        let aws = join(&["AK", "IA", "IOSFODNN7EXAMPLE "]);
        assert_eq!(
            s.scan_targz(&gz(format!("aws={aws}").as_bytes()), 1 << 20).unwrap(),
            Some(FoundShape { shape: "an AWS key".into(), file: None })
        );
        // Two files each holding a shape: the first one's file, in the archive's order.
        let t = tree(&[("b.json", ghp.as_bytes()), ("a.json", ghp.as_bytes())]);
        assert_eq!(s.scan_targz(&t, 1 << 20).unwrap().unwrap().file.as_deref(), Some("b.json"));
        // The same across reads: a shape, more than a window of other bytes, then a shape
        // in a later file. The first is the one kept.
        let t = tree(&[("first.json", ghp.as_bytes()), ("pad", &vec![b'.'; 3 << 20][..]), ("last.json", ghp.as_bytes())]);
        assert_eq!(s.scan_targz(&t, 8 << 20).unwrap().unwrap().file.as_deref(), Some("first.json"));
        // A shape near the start, then more than the cap: the cap still applies.
        // The shape is in the first read, which is well inside the cap.
        let t = tree(&[("f", ghp.as_bytes()), ("g", &vec![0u8; 4 << 20][..])]);
        assert_eq!(s.scan_targz(&t, 2 << 20).unwrap_err().code, "broker_too_large");
        // check_targz on the same input still refuses at the shape, as before.
        assert_eq!(s.check_targz(&t, 2 << 20).unwrap_err().code, "broker_secret");
        // Not gzip: refused as before.
        assert_eq!(s.scan_targz(b"not gzip", 1 << 20).unwrap_err().code, "broker_bad_request");
        // A whole gzip member holding a shape, then bytes that are no gzip stream: the scan
        // reads on past the shape, so the broken stream is still refused.
        let mut broken = gz(format!("aws={aws}").as_bytes());
        broken.extend_from_slice(b"not a second gzip member");
        assert_eq!(s.scan_targz(&broken, 1 << 20).unwrap_err().code, "broker_bad_request");
    }

    /// A move from one profile to another, as a profile change makes it: the new one named and
    /// judged (check 3 first), then the switch rule against the current one read now.
    fn check_switch(c: &Config, client: &str, cur: &str, new: &str, revoked: bool) -> Result<(), BrokerError> {
        let a = &c.clients[client];
        let (list, union) = crate::profiles::judge(a, &[new.to_string()], &[])?;
        crate::profiles::check_switch(a, &crate::profiles::now(c, client, cur, None), &list, &[], &union, revoked)
    }

    #[test]
    fn tighten_only() {
        let c = cfg();
        for (cur, new) in [("deny-all", "deny-all"), ("narrow", "deny-all"), ("open", "deny-all"), ("docs", "narrow"), ("open", "narrow"), ("docs", "docs"), ("open", "docs"), ("open", "open")] {
            assert!(check_switch(&c, "assistant", cur, new, false).is_ok(), "{cur} -> {new}");
        }
        for (cur, new) in [("deny-all", "narrow"), ("narrow", "docs"), ("docs", "open"), ("deny-all", "open")] {
            assert_eq!(check_switch(&c, "assistant", cur, new, false).unwrap_err().code, "broker_widen", "{cur} -> {new}");
        }
        assert_eq!(check_switch(&c, "assistant", "deny-all", "nope", false).unwrap_err().code, "broker_unknown_profile");
    }

    #[test]
    fn own_profiles() {
        let c = cfg();
        for (cur, new) in [("github", "deny-all"), ("deny-all", "deps-rust"), ("deps-rust", "github"), ("deny-all", "github")] {
            assert!(check_switch(&c, "bot", cur, new, false).is_ok(), "{cur} -> {new}");
        }
        assert_eq!(check_switch(&c, "bot", "deny-all", "open", false).unwrap_err().code, "broker_widen", "never allow-all");
        assert_eq!(check_switch(&c, "bot", "deny-all", "docs", false).unwrap_err().code, "broker_unknown_profile");
    }

    #[test]
    fn the_names_the_runner_takes() {
        let c = cfg();
        assert_eq!(c.clients["assistant"].profile("deny-all").unwrap().runner_names(), (vec![], false));
        assert_eq!(c.clients["assistant"].profile("open").unwrap().runner_names(), (vec![], true));
        assert_eq!(
            c.clients["assistant"].profile("wild").unwrap().runner_names(),
            (vec!["*.example.org".to_string(), "docs.rs".to_string()], false),
            "a *.suffix entry passes as it is"
        );
        assert_eq!(c.runner("assistant"), "host1", "optional while there is one runner");
        assert_eq!(c.runner("bot"), "host1");
        assert_eq!(c.workspaces_max("bot"), 2, "max_persistent (0) + the budget's running cap");
        assert_eq!(c.workspaces_max("assistant"), 14, "max_persistent (2) + protected_max (4) + 8, the count of a budget without a running cap");
    }

    #[test]
    fn config_rejects() {
        let bad = [
            CFG.replace("[profiles.open]\n        mode = \"allow-all\"", "[profiles.deny-all]\n        mode = \"allow-all\""),
            format!("metrics_listen = \"0.0.0.0:9\"\n{CFG}"),
            // Unix is the only kind of listener, one per client.
            CFG.replace("/tmp/x/bot.sock", "/tmp/x/assistant.sock"),
            CFG.replace("kind = \"unix\", path = \"/tmp/x/bot.sock\"", "kind = \"vsock\", path = \"/tmp/x/bot.sock\""),
            CFG.replace("uid = \"chatbot\"", "uid = \"chatbot\", allow_from = [\"127.0.0.1\"]"),
            CFG.replace("budget = \"bot\"", "budget = \"nobody\""),
            CFG.replace("max_vcpus = 1", "max_vcpus = 17"),
            CFG.replace("kind = \"unix\", path", "kind = \"unix\", port = 1, path"),
            CFG.replace("widen = \"own-profiles\"", "widen = \"anything\""),
            // The Vercel days' keys, refused loudly.
            format!("vercel_api = \"https://api.vercel.com\"\n{CFG}"),
            format!("token_file = \"/dev/null\"\n{CFG}"),
            format!("project_id = \"prj_x\"\n{CFG}"),
            format!("region = \"lhr1\"\n{CFG}"),
            format!("egress_proxy = \"http://127.0.0.1:3130\"\n{CFG}"),
            format!("egress_proxy = \"http://127.0.0.1:3130\"\n{}", CFG.replace("[sweep]", "[sweep]\nsnapshot_grace_secs = 1")),
            CFG.replace("[limits]", "[limits]\ncreate_wait_secs = 1"),
            CFG.replace("[limits]", "[limits]\nmax_running_total = 1"),
            // Runners.
            CFG.replace("[runners.host1]\n        socket = \"/run/hostside-runner/api.sock\"", "[runners.host1]\n        socket = \"relative/path\""),
            CFG.replace("        runner = \"host1\"\n        widen", "        runner = \"elsewhere\"\n        widen"),
            format!("{CFG}\n[runners.desktop]\nsocket = \"/run/hostside-runner/api.sock\"\n"),
            // The new caps.
            CFG.replace("extend_max_ms = 60000", "extend_max_ms = 60000\nmem_mib_default = 4096"),
            CFG.replace("extend_max_ms = 60000", "extend_max_ms = 60000\ndisk_mib_max = 0"),
            CFG.replace("extend_max_ms = 60000", "extend_max_ms = 60000\nworkspaces_max = 0"),
        ];
        for b in bad {
            assert!(Config::parse(&b).is_err(), "{b}");
        }
        assert!(Config::parse(CFG).is_ok());
        // A config of the TCP days says what to write instead.
        let tcp = CFG.replace(
            "{ kind = \"unix\", path = \"/tmp/x/bot.sock\", uid = \"chatbot\" }",
            &format!("{{ kind = \"tcp\", addr = \"127.0.0.1:7701\", token_sha256 = \"{}\" }}", "0".repeat(64)),
        );
        let e = Config::parse(&tcp).unwrap_err();
        assert!(e.contains("listen kind \"tcp\" is gone: unix is the only kind"), "{e}");
        let two = format!("{CFG}\n[runners.desktop]\nsocket = \"/run/hostside-runner/api.sock\"\n");
        assert!(Config::parse(&two).unwrap_err().contains("every client names its runner"));
        let two = two.replace("        budget = \"assistant\"", "        runner = \"host1\"\n        budget = \"assistant\"");
        assert!(Config::parse(&two).is_ok());
    }

    #[test]
    fn grant_selection_and_switch_rules() {
        let cfg_text = format!(
            "{CFG}\n\
            [clients.assistant.grants.\"gh.read\"]\n\
            [clients.assistant.grants.\"gh.write\"]\n\
            [clients.assistant.grant_sets]\n\
            read = [\"gh.read\"]\n\
            [clients.bot.grants.\"gh.read\"]\n\
            [clients.bot.grants.\"docs.search\"]\n\
            [clients.bot.grant_sets]\n\
            read = [\"gh.read\"]\n\
            docs = [\"docs.search\"]\n"
        );
        let c = Config::parse(&cfg_text).unwrap();
        let assistant = &c.clients["assistant"];
        let bot = &c.clients["bot"];

        // parse_grant_selection: none, grants array, grant_set, rejections.
        assert_eq!(parse_grant_selection(assistant, json!({}).as_object().unwrap(), &[]).unwrap(), None);
        assert_eq!(
            parse_grant_selection(assistant, json!({"grants": ["gh.write", "gh.read", "gh.write"]}).as_object().unwrap(), &[]).unwrap(),
            Some((vec!["gh.read".into(), "gh.write".into()], None))
        );
        assert_eq!(
            parse_grant_selection(assistant, json!({"grant_set": "read"}).as_object().unwrap(), &[]).unwrap(),
            Some((vec!["gh.read".into()], Some("read".into())))
        );
        assert_eq!(
            parse_grant_selection(assistant, json!({"grants": [], "grant_set": "read"}).as_object().unwrap(), &[]).unwrap_err().code,
            "broker_bad_request"
        );
        assert_eq!(
            parse_grant_selection(assistant, json!({"grants": [{"scope": {}}]}).as_object().unwrap(), &[]).unwrap_err().code,
            "broker_bad_request"
        );
        assert_eq!(
            parse_grant_selection(assistant, json!({"grants": "gh.read"}).as_object().unwrap(), &[]).unwrap_err().code,
            "broker_bad_request"
        );
        assert_eq!(
            parse_grant_selection(assistant, json!({"grant_set": 123}).as_object().unwrap(), &[]).unwrap_err().code,
            "broker_bad_request"
        );
        assert_eq!(
            parse_grant_selection(assistant, json!({"grants": ["unknown.cap"]}).as_object().unwrap(), &[]).unwrap_err().code,
            "broker_widen"
        );
        assert_eq!(
            parse_grant_selection(assistant, json!({"grant_set": "unknown_set"}).as_object().unwrap(), &[]).unwrap_err().code,
            "broker_widen"
        );

        // A name of the sandbox's own part is the client's (proposal 0016, `R-88`, `R-102`): taken
        // in `grants` and left out of the menu's list, whether or not the menu has it too; a name
        // of neither is unknown, whatever its spelling; a grant set that has one is refused.
        let own = ["gh.read".to_string(), "tracker.read".to_string()];
        assert_eq!(
            parse_grant_selection(assistant, json!({"grants": ["gh.write", "gh.read", "tracker.read"]}).as_object().unwrap(), &own).unwrap(),
            Some((vec!["gh.write".into()], None))
        );
        assert_eq!(parse_grant_selection(assistant, json!({"grants": ["tracker.read"]}).as_object().unwrap(), &own).unwrap(), Some((vec![], None)));
        for name in ["tracker.write", "own.tracker.read"] {
            let e = parse_grant_selection(assistant, json!({"grants": [name]}).as_object().unwrap(), &own).unwrap_err();
            assert_eq!((e.code, e.message.as_str()), ("broker_widen", format!("capability grant {name:?} is not configured for this client").as_str()));
        }
        let e = parse_grant_selection(assistant, json!({"grant_set": "read"}).as_object().unwrap(), &own).unwrap_err();
        assert_eq!((e.code, e.message.as_str()), ("broker_refused", OWN_IN_GRANT_SET));
        assert!(parse_grant_selection(assistant, json!({"grant_set": "read"}).as_object().unwrap(), &["tracker.read".to_string()]).is_ok());

        // TightenOnly: subset allowed, widening refused, removed config grant drops out of cur.
        assert_eq!(
            check_grant_switch(assistant, &["gh.read".into(), "gh.write".into()], &["gh.read".into()], None).unwrap(),
            vec!["gh.read"]
        );
        assert_eq!(
            check_grant_switch(assistant, &["gh.read".into()], &[], None).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            check_grant_switch(assistant, &["gh.read".into()], &["gh.write".into()], None).unwrap_err().code,
            "broker_widen"
        );
        assert_eq!(
            check_grant_switch(assistant, &["removed.cap".into()], &["gh.read".into()], None).unwrap_err().code,
            "broker_widen"
        );

        // OwnProfiles: empty allowed, subset allowed, named grant_set allowed, ad-hoc widen refused.
        assert_eq!(
            check_grant_switch(bot, &["gh.read".into()], &["docs.search".into()], Some("docs")).unwrap(),
            vec!["docs.search"]
        );
        assert_eq!(
            check_grant_switch(bot, &["gh.read".into()], &[], None).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            check_grant_switch(bot, &["gh.read".into()], &["docs.search".into()], None).unwrap_err().code,
            "broker_widen"
        );

        // check_grant_narrow_only: never widens even under OwnProfiles.
        assert_eq!(
            check_grant_narrow_only(bot, &["gh.read".into(), "docs.search".into()], &["gh.read".into()]).unwrap(),
            vec!["gh.read"]
        );
        assert_eq!(
            check_grant_narrow_only(bot, &[], &["gh.read".into()]).unwrap_err().code,
            "broker_widen"
        );

        // Sticky revoke (F-7): OwnProfiles cannot widen profile or grants once revoked.
        assert_eq!(check_switch(&c, "bot", "deny-all", "github", true).unwrap_err().code, "broker_widen");
        assert!(check_switch(&c, "bot", "deny-all", "deny-all", true).is_ok());
        assert_eq!(
            check_grant_switch_revoked(bot, &[], &["gh.read".into()], Some("read"), true, false)
                .unwrap_err()
                .code,
            "broker_widen"
        );
        assert_eq!(
            check_grant_switch_revoked(bot, &[], &[], None, true, false).unwrap(),
            Vec::<String>::new()
        );
    }

    /// HS-88: an environment's defaults go into a create by group: `{profile}`,
    /// `{grants, grant_set}` and `{persistent, snapshot_expiry_ms}` whole, and only when the
    /// body says none of the group; `vcpus`, `mem_mib` (said also as `mem_mb`) and
    /// `timeout_ms` one by one.
    #[test]
    fn defaults_by_group() {
        let d = json!({"profile": "github", "grant_set": "read", "persistent": true, "snapshot_expiry_ms": 5,
                       "vcpus": 2, "mem_mib": 1536, "timeout_ms": 9});
        let d = d.as_object().unwrap();
        let merged = |body: Value| {
            let mut b = body.as_object().unwrap().clone();
            apply_defaults(&mut b, d);
            Value::Object(b)
        };
        assert_eq!(merged(json!({})), Value::Object(d.clone()), "every default");
        assert_eq!(
            merged(json!({"persistent": false})),
            json!({"profile": "github", "grant_set": "read", "persistent": false, "vcpus": 2, "mem_mib": 1536, "timeout_ms": 9}),
            "persistent said: no keeping comes with it"
        );
        assert_eq!(merged(json!({"snapshot_expiry_ms": 7}))["persistent"], Value::Null, "the group is whole or none");
        assert_eq!(merged(json!({"grants": []}))["grant_set"], Value::Null, "grants: [] over a default set");
        assert_eq!(merged(json!({"grants": []}))["grants"], json!([]));
        assert_eq!(merged(json!({"grant_set": "x"}))["grant_set"], json!("x"));
        // A grant set stated over defaults that hold `grants`: the group is the body's, whole.
        let mut b = json!({"grant_set": "x"}).as_object().unwrap().clone();
        apply_defaults(&mut b, json!({"profile": "github", "grants": ["git.push"]}).as_object().unwrap());
        assert_eq!(Value::Object(b), json!({"grant_set": "x", "profile": "github"}), "grant_set over default grants");
        let mut b = json!({"grants": ["git.fetch"]}).as_object().unwrap().clone();
        apply_defaults(&mut b, json!({"grants": ["git.push"], "grant_set": "read"}).as_object().unwrap());
        assert_eq!(Value::Object(b), json!({"grants": ["git.fetch"]}), "grants over a default grants and grant_set");
        let one = merged(json!({"mem_mb": 1024, "vcpus": 1, "profile": "deny-all"}));
        assert_eq!((one["mem_mib"].clone(), one["mem_mb"].clone()), (Value::Null, json!(1024)), "mem_mb says the memory");
        assert_eq!((one["vcpus"].clone(), one["timeout_ms"].clone(), one["profile"].clone()), (json!(1), json!(9), json!("deny-all")));
        let mut b = Map::new();
        apply_defaults(&mut b, &Map::new());
        assert!(b.is_empty(), "no defaults, nothing taken");
    }

    /// HS-88 (R6): check 3, a `PUT`'s defaults judged as a create from the build sandbox's
    /// state would be, in SPEC's order (*Environments*, check 3); what is kept is clamped.
    #[test]
    fn plan_defaults_in_order() {
        let c = cfg();
        let scopes = crate::narrow::Scopes::new();
        let plan = |client: &str, d: Value| plan_defaults(&c, client, d.as_object().unwrap(), "deny-all", None, &[], &scopes);
        let code = |client: &str, d: Value| plan(client, d).unwrap_err().code;
        // Of two faults, the earlier check's code.
        assert_eq!(code("bot", json!({"profile": "nope", "persistent": true})), "broker_unknown_profile");
        assert_eq!(code("bot", json!({"persistent": true, "mem_mib": 999_999})), "broker_refused", "persistence before the memory");
        let e = plan("assistant", json!({"mem_mib": 999_999, "snapshot_expiry_ms": 5})).unwrap_err();
        assert_eq!((e.code, e.cap.map(|c| c.0)), ("broker_quota", Some(cap::MEM)), "the memory before the keeping");
        assert_eq!(code("assistant", json!({"mem_mb": 999_999})), "broker_quota", "mem_mb says the memory");
        assert_eq!(code("assistant", json!({"snapshot_expiry_ms": 5, "grants": "x"})), "broker_refused", "the keeping before the grants");
        assert_eq!(code("assistant", json!({"grants": "x", "profile": "open"})), "broker_bad_request", "the grants' shape before the profile switch");
        // Both refusals are broker_widen: the message tells which came first, the grant's.
        let e = plan("assistant", json!({"grants": ["nope"], "profile": "open"})).unwrap_err();
        assert_eq!(e.code, "broker_widen");
        assert!(e.message.contains("\"nope\"") && !e.message.contains("profile"), "the unknown grant before the switch: {}", e.message);
        assert_eq!(code("assistant", json!({"profile": "open"})), "broker_widen", "a widening switch from the build sandbox's profile");
        assert_eq!(code("assistant", json!({"vcpus": 0, "profile": "open"})), "broker_widen", "the switches before the clamped sizes");
        assert_eq!(code("assistant", json!({"vcpus": 0})), "broker_bad_request");
        // Kept as given, clamped where a create would clamp.
        let kept = plan("bot", json!({"vcpus": 9, "timeout_ms": 999_999_999, "profile": "github"})).unwrap();
        assert_eq!(Value::Object(kept), json!({"vcpus": 1, "timeout_ms": 60_000, "profile": "github"}));
        let kept = plan("assistant", json!({"persistent": true, "snapshot_expiry_ms": 999_999_999_999u64, "grants": []})).unwrap();
        assert_eq!(Value::Object(kept), json!({"persistent": true, "snapshot_expiry_ms": 604_800_000, "grants": []}));
    }

    /// HS-87: check 3 with a list: its checks 3 to 5 first (before `persistent`), the switch
    /// against the sandbox's last after the other defaults (so a memory over the cap is
    /// `broker_quota` before a wider list is `broker_widen`); a list kept sorted, `profile` as
    /// named.
    #[test]
    fn plan_defaults_with_lists() {
        let c = cfg();
        let scopes = crate::narrow::Scopes::new();
        let plan = |client: &str, d: Value, row: &str| plan_defaults(&c, client, d.as_object().unwrap(), row, None, &[], &scopes);
        let code = |client: &str, d: Value, row: &str| plan(client, d, row).unwrap_err().code;
        let two = r#"["narrow","wild"]"#;
        let kept = plan("assistant", json!({"profiles": ["wild", "narrow"]}), two).unwrap();
        assert_eq!(Value::Object(kept), json!({"profiles": ["narrow", "wild"]}), "kept sorted");
        let kept = plan("assistant", json!({"profile": "narrow"}), two).unwrap();
        assert_eq!(Value::Object(kept), json!({"profile": "narrow"}), "the one key named");
        assert_eq!(code("bot", json!({"profiles": ["github", "nope"], "persistent": true}), "github"), "broker_unknown_profile", "check 3 before persistent");
        assert_eq!(code("bot", json!({"profiles": ["github", "deny-all"], "persistent": true}), "github"), "broker_bad_request", "check 4 before persistent");
        let e = plan("assistant", json!({"profiles": ["docs", "wild"], "mem_mib": 999_999}), "deny-all").unwrap_err();
        assert_eq!((e.code, e.cap.map(|c| c.0)), ("broker_quota", Some(cap::MEM)), "the memory before the switch");
        assert_eq!(code("assistant", json!({"profiles": ["docs", "wild"]}), "docs"), "broker_widen", "wider than the sandbox's last");
        assert!(plan("assistant", json!({"profiles": ["docs", "narrow"]}), "docs").is_ok(), "the same union");
        assert!(plan("assistant", json!({"profile": "narrow"}), two).is_ok(), "within the sandbox's list");
        assert!(plan("bot", json!({"profiles": ["deps-rust", "github"]}), "github").is_ok(), "own-profiles");
        // The sandbox's last read now: a list that fell back is deny-all.
        let gone = r#"["gone","narrow"]"#;
        assert_eq!(code("assistant", json!({"profile": "narrow"}), gone), "broker_widen");
        assert!(plan("assistant", json!({}), gone).is_ok(), "defaults that name none are deny-all");
    }

    /// HS-88: a `PUT`'s body, the request alone (check 1), in SPEC's order.
    #[test]
    fn environment_put_shape() {
        let c = cfg();
        let p = |v: Value| parse_env_put(&c.clients["assistant"], v.as_object().unwrap());
        let code = |v: Value| p(v).unwrap_err().code;
        let ok = p(json!({"source": {"sandbox": "sw-bot-1"}, "recipe": "a".repeat(64), "sandbox": {"profile": "nope", "grants": ["nope"]}})).unwrap();
        assert_eq!((ok.sandbox.as_str(), ok.recipe.as_deref().map(str::len)), ("sw-bot-1", Some(64)));
        assert_eq!(ok.defaults["profile"], "nope", "no name is judged here");
        assert_eq!(p(json!({"source": {"sandbox": "s"}, "recipe": null})).unwrap().recipe, None);
        for source in [json!(42), json!("x"), json!({}), json!({"from": "x"}), json!({"sandbox": 5}), json!({"sandbox": "a b"}), json!({"sandbox": "a", "from": "b"})] {
            assert_eq!(code(json!({"source": source})), "broker_refused", "{source}");
        }
        assert_eq!(code(json!({})), "broker_refused", "source missing");
        assert_eq!(code(json!({"source": {"sandbox": "s"}, "extra": 1})), "broker_refused");
        assert_eq!(code(json!({"extra": 1, "recipe": 5})), "broker_refused", "an unknown field first");
        assert_eq!(code(json!({"source": 1, "recipe": 5})), "broker_refused", "the source before the recipe");
        for recipe in [json!("A".repeat(64)), json!("a".repeat(63)), json!(5), json!("g".repeat(64))] {
            assert_eq!(code(json!({"source": {"sandbox": "s"}, "recipe": recipe})), "broker_bad_request");
        }
        assert_eq!(code(json!({"source": {"sandbox": "s"}, "recipe": 5, "sandbox": {"disk_mib": 1}})), "broker_bad_request", "the recipe before the sandbox");
        assert_eq!(code(json!({"source": {"sandbox": "s"}, "sandbox": []})), "broker_bad_request");
        for k in ["disk_mib", "mem_mb", "disk_mb", "env", "task", "source", "narrow", "x"] {
            assert_eq!(code(json!({"source": {"sandbox": "s"}, "sandbox": {k: 1, "vcpus": "x"}})), "broker_refused", "{k}: a key off the list before any value");
        }
        for bad in [
            json!({"vcpus": 0}), json!({"vcpus": "2"}), json!({"timeout_ms": -1}), json!({"snapshot_expiry_ms": 1.5}),
            json!({"mem_mib": 0}), json!({"grants": "x"}), json!({"grants": [1]}), json!({"grant_set": 1}),
            json!({"profile": 1}), json!({"persistent": "yes"}), json!({"grants": [], "grant_set": "x"}),
            json!({"profiles": "a"}), json!({"profiles": []}), json!({"profiles": ["a", "a"]}), json!({"profile": "a", "profiles": ["a"]}),
        ] {
            assert_eq!(code(json!({"source": {"sandbox": "s"}, "sandbox": bad})), "broker_bad_request", "{bad}");
        }
        // HS-87: the profile keys at the profile's place, check 1 (both) before check 2 (the
        // shape of either), as at a create and a profile change.
        let msg = |d: Value| p(json!({"source": {"sandbox": "s"}, "sandbox": d})).unwrap_err().message.clone();
        assert_eq!(msg(json!({"profiles": 5, "vcpus": 0})), "sandbox.profiles must be an array of profile names");
        assert_eq!(msg(json!({"profiles": ["a", "b", "c", "d", "e", "f", "g", "h", "i"]})), "sandbox.profiles names one to eight profiles");
        for both in [json!({"profile": 5, "profiles": ["a"]}), json!({"profile": "a", "profiles": 5}), json!({"profile": "a", "profiles": ["a"]})] {
            assert_eq!(msg(both.clone()), "give sandbox.profile or sandbox.profiles, not both", "{both}");
        }
        assert_eq!(msg(json!({"profile": "a", "profiles": ["a"], "grants": [], "grant_set": "x"})), "give sandbox.profile or sandbox.profiles, not both");
        let ok = p(json!({"source": {"sandbox": "s"}, "sandbox": {"profiles": ["b", "a"]}})).unwrap();
        assert_eq!(ok.defaults["profiles"], json!(["b", "a"]), "no name judged, nothing sorted yet");
    }

    #[test]
    fn environment_names() {
        let forty = "a".repeat(40);
        for good in ["a", "0", "rust-web", "a-", forty.as_str()] {
            assert!(valid_env_name(good), "{good}");
        }
        let forty_one = "a".repeat(41);
        for bad in ["", "-a", "A", "a_b", "a.b", "a b", forty_one.as_str()] {
            assert!(!valid_env_name(bad), "{bad}");
        }
        assert_eq!(plan("assistant", json!({"source": {"environment": "rust"}})).unwrap().source_environment.as_deref(), Some("rust"));
        assert_eq!(refused("assistant", json!({"source": {"environment": "Rust"}})), "broker_refused");
    }

    /// HS-88: `stale` in SPEC's three steps, down a chain.
    #[test]
    fn stale_in_its_three_steps() {
        let env = |name: &str, build: i64, base: Option<&str>, from: Option<(&str, i64)>| crate::db::Env {
            id: build,
            client: "c".into(),
            name: name.into(),
            runner: "r".into(),
            vm_id: format!("v-{build}"),
            build,
            built_ms: 0,
            made_from: "s".into(),
            from_name: from.map(|f| f.0.to_string()),
            from_build: from.map(|f| f.1),
            base: base.map(String::from),
            recipe: None,
            disk_mb: 1,
            disk_used_bytes: None,
            defaults: "{}".into(),
            profile: "deny-all".into(),
            allow: None,
            grants: None,
            grant_scopes: None,
            tainted: false,
            logs_until: None,
            last_create_ms: None,
        };
        let some = |i: &str| -> Option<String> { Some(i.to_string()) };
        let table = [env("base", 1, Some("img1"), None), env("mid", 3, Some("img1"), Some(("base", 1)))];
        let lookup = |n: &str| table.iter().find(|e| e.name == n).cloned();
        let img1 = |_: &str| some("img1");
        let img2 = |_: &str| some("img2");
        let none = |_: &str| None;
        let top = env("top", 4, Some("img1"), Some(("mid", 3)));
        assert_eq!(stale(&top, &lookup, &img1), Some(false));
        assert_eq!(stale(&top, &lookup, &img2), Some(true), "the image moved");
        assert_eq!(stale(&top, &lookup, &none), None, "no reading");
        let other = env("top", 4, Some("img1"), Some(("mid", 2)));
        assert_eq!(stale(&other, &lookup, &none), Some(true), "another build beneath, whatever the image");
        let orphaned = env("top", 4, Some("img1"), Some(("gone", 2)));
        assert_eq!(stale(&orphaned, &lookup, &none), Some(true), "the one beneath gone");
        let null_base = env("top", 4, None, Some(("mid", 3)));
        assert_eq!(stale(&null_base, &lookup, &img1), None);
        let table2 = [env("base", 1, None, None), env("mid", 3, Some("img1"), Some(("base", 1)))];
        let lookup2 = |n: &str| table2.iter().find(|e| e.name == n).cloned();
        assert_eq!(stale(&top, &lookup2, &img1), None, "null beneath is null");
        assert_eq!(stale(&top, &lookup2, &img2), None, "null beneath is null though the top's own base differs: step 2 before step 3");
        let table3 = [env("base", 1, Some("old"), None), env("mid", 3, Some("img1"), Some(("base", 1)))];
        let lookup3 = |n: &str| table3.iter().find(|e| e.name == n).cloned();
        assert_eq!(stale(&top, &lookup3, &img1), Some(true), "staleness carries down a chain");
    }
    // ---- Trusted clients: the limits at the calls (HS-152) ----

    /// A trusted client with nothing written beside a budget-less one with the key and its own
    /// numbers written, and one without the key at all.
    const TRUSTED: &str = r#"
        db_path = ":memory:"
        [runners.host1]
        socket = "/run/hostside-runner/api.sock"
        [budgets.sized]
        max_vcpus = 3
        [clients.free]
        listen = { path = "/tmp/x/free.sock", uid = 1 }
        trusted = true
        [clients.written]
        listen = { path = "/tmp/x/written.sock", uid = 2 }
        trusted = true
        budget = "sized"
        mem_mib_max = 1024
        disk_mib_max = 4096
        timeout_max_ms = 60000
        [clients.plain]
        listen = { path = "/tmp/x/plain.sock", uid = 3 }
    "#;

    fn tplan(client: &str, body: Value) -> Result<CreatePlan, BrokerError> {
        plan_create(&Config::parse(TRUSTED).unwrap(), client, &secrets(), body.as_object().unwrap(), &[])
    }

    #[test]
    fn a_trusted_client_with_no_limits_is_not_clamped_and_is_refused_past_the_brokers_ceilings() {
        // Not clamped: the runner judges what is over its maximum.
        let p = tplan("free", json!({"vcpus": 16, "mem_mib": 1_048_576, "disk_mib": 16_777_216, "timeout_ms": 31_536_000_000u64})).unwrap();
        assert_eq!((p.vcpus, p.mem_mb, p.disk_mb, p.timeout_ms), (16, 1_048_576, 16_777_216, Length::Ms(31_536_000_000)));
        // A create that asks for nothing gets the defaults, as ever.
        let p = tplan("free", json!({})).unwrap();
        assert_eq!((p.vcpus, p.mem_mb, p.disk_mb, p.timeout_ms), (1, 512, 2048, Length::Ms(300_000)));
        // One past a ceiling is the broker's own `broker_bad_request`, naming it.
        for (body, said) in [
            (json!({"vcpus": 17}), "vcpus 17 is over 16, the most any host allows"),
            (json!({"vcpus": 20}), "vcpus 20 is over 16, the most any host allows"),
            (json!({"mem_mib": 1_048_577}), "mem_mib 1048577 is over 1048576, the most any host allows"),
            (json!({"mem_mb": 2_000_000}), "mem_mib 2000000 is over 1048576, the most any host allows"),
            (json!({"disk_mib": 16_777_217}), "disk_mib 16777217 is over 16777216, the most any host allows"),
            (json!({"timeout_ms": 31_536_000_001u64}), "timeout_ms 31536000001 is over 31536000000, the most any host allows"),
        ] {
            let e = tplan("free", body.clone()).unwrap_err();
            assert_eq!((e.status, e.code), (StatusCode::BAD_REQUEST, "broker_bad_request"), "{body}");
            assert_eq!(e.message, said, "{body}");
        }
        // A bad value is still a bad value.
        assert_eq!(tplan("free", json!({"vcpus": 0})).unwrap_err().code, "broker_bad_request");
        assert_eq!(tplan("free", json!({"timeout_ms": "x"})).unwrap_err().code, "broker_bad_request");
    }

    #[test]
    fn a_trusted_clients_written_limit_holds_as_for_any_client() {
        // vcpus clamped to the budget's stated number; memory and disk refused over their caps;
        // the timeout clamped.
        let p = tplan("written", json!({"vcpus": 9, "timeout_ms": 999_999})).unwrap();
        assert_eq!((p.vcpus, p.timeout_ms), (3, Length::Ms(60_000)));
        let e = tplan("written", json!({"mem_mib": 2048})).unwrap_err();
        assert_eq!((e.status, e.code), (StatusCode::FORBIDDEN, "broker_quota"));
        assert!(e.message.contains("mem_mib_max (1024)"), "{}", e.message);
        let e = tplan("written", json!({"disk_mib": 8192})).unwrap_err();
        assert_eq!(e.code, "broker_quota");
        assert!(e.message.contains("disk_mib_max (4096)"), "{}", e.message);
    }

    #[test]
    fn a_client_without_the_key_is_clamped_and_refused_as_before() {
        let p = tplan("plain", json!({"vcpus": 9, "timeout_ms": 99_999_999})).unwrap();
        assert_eq!((p.vcpus, p.timeout_ms), (2, Length::Ms(1_800_000)));
        let e = tplan("plain", json!({"mem_mib": 2000})).unwrap_err();
        assert_eq!(e.code, "broker_quota");
        assert_eq!(e.message, "2000 MiB of memory is over plain's mem_mib_max (1024)");
        let e = tplan("plain", json!({"disk_mib": 5000})).unwrap_err();
        assert_eq!(e.message, "5000 MiB of disk is over plain's disk_mib_max (4096)");
    }

    #[test]
    fn an_environments_defaults_for_a_trusted_client_are_not_clamped_and_hold_the_ceilings() {
        let c = Config::parse(TRUSTED).unwrap();
        let put = |client: &str, d: Value| plan_defaults(&c, client, d.as_object().unwrap(), "deny-all", None, &[], &Default::default());
        let kept = put("free", json!({"vcpus": 16, "mem_mib": 4096, "timeout_ms": 90_000_000})).unwrap();
        assert_eq!((kept["vcpus"].as_u64(), kept["mem_mib"].as_u64(), kept["timeout_ms"].as_u64()), (Some(16), Some(4096), Some(90_000_000)));
        assert_eq!(put("free", json!({"vcpus": 17})).unwrap_err().code, "broker_bad_request");
        assert_eq!(put("free", json!({"mem_mib": 1_048_577})).unwrap_err().code, "broker_bad_request");
        assert_eq!(put("free", json!({"timeout_ms": 31_536_000_001u64})).unwrap_err().code, "broker_bad_request");
        let kept = put("written", json!({"vcpus": 9, "timeout_ms": 999_999})).unwrap();
        assert_eq!((kept["vcpus"].as_u64(), kept["timeout_ms"].as_u64()), (Some(3), Some(60_000)));
        assert_eq!(put("written", json!({"mem_mib": 2048})).unwrap_err().code, "broker_quota");
        let kept = put("plain", json!({"vcpus": 9, "timeout_ms": 99_999_999})).unwrap();
        assert_eq!((kept["vcpus"].as_u64(), kept["timeout_ms"].as_u64()), (Some(2), Some(1_800_000)));
    }

    #[test]
    fn a_trusted_clients_command_timeout_is_not_clamped_but_holds_the_ceiling() {
        let c = Config::parse(TRUSTED).unwrap();
        let m = |v: Value| v.as_object().unwrap().clone();
        let run = |client: &str, body: Value| plan_command(&c.clients[client], &secrets(), &m(body));
        assert_eq!(run("free", json!({"command": "true", "timeout_ms": 90_000_000})).unwrap().timeout_ms, Some(90_000_000));
        assert_eq!(run("free", json!({"command": "true"})).unwrap().timeout_ms, None);
        let e = run("free", json!({"command": "true", "timeout_ms": 31_536_000_001u64})).unwrap_err();
        assert_eq!((e.code, e.message.as_str()), ("broker_bad_request", "timeout_ms 31536000001 is over 31536000000, the most any host allows"));
        assert_eq!(run("written", json!({"command": "true", "timeout_ms": 90_000_000})).unwrap().timeout_ms, Some(60_000));
        assert_eq!(run("plain", json!({"command": "true", "timeout_ms": 99_999_999_999u64})).unwrap().timeout_ms, Some(1_800_000));
    }
    const OWN: &str = r#"
        db_path = ":memory:"
        [runners.host1]
        socket = "/run/hostside-runner/api.sock"
        [profiles.github]
        allow = ["github.com"]
        [clients.maker]
        listen = { path = "/tmp/x/maker.sock", uid = 1 }
        trusted = true
        [clients.profiled]
        listen = { path = "/tmp/x/profiled.sock", uid = 2 }
        trusted = true
        profiles = ["github"]
        [clients.widened]
        listen = { path = "/tmp/x/widened.sock", uid = 3 }
        trusted = true
        widen = "tighten-only"
        [clients.bot]
        listen = { path = "/tmp/x/bot.sock", uid = 4 }
        widen = "own-profiles"
        profiles = ["github"]
    "#;

    /// A part as the tests send it: one upstream, one capability of the client's own, and a
    /// key for the upstream (built from pieces, so no key's shape sits in the repository).
    fn own_part() -> Value {
        json!({
            "upstreams": {"search": {"base": "https://api.ownsandbox.example", "auth": {"bearer": format!("{}{}", "t_", "0wn-K9e2F6a1B4c7D8e3F5a0")}}},
            "capabilities": {"own.search": {"upstream": "search", "path": "/v1/own-9f3a/search"}},
            "keys": {"search": "v1"},
        })
    }

    /// Who may send a client's own capabilities (H-62), and the shape of the part: each
    /// refusal one fixed sentence, quoting nothing of the field.
    #[test]
    fn own_is_judged_for_who_may_send_it_and_for_its_shape() {
        let c = Config::parse(OWN).unwrap();
        let take = |client: &str, v: Value| {
            let mut m = json!({"profile": "github", "own": v}).as_object().unwrap().clone();
            take_own(&c.clients[client], &mut m).map(|o| o.map(|o| o.get().clone()))
        };
        let say = |client: &str, v: Value, code: &'static str, sentence: &str| {
            let e = take(client, v).err().unwrap_or_else(|| panic!("{sentence}"));
            assert_eq!((e.code, e.message.as_str()), (code, sentence));
        };
        // Who may: judged first, whatever the part holds.
        assert!(c.clients["maker"].may_own() && !c.clients["profiled"].may_own() && !c.clients["widened"].may_own() && !c.clients["bot"].may_own());
        say("bot", json!(5), "broker_refused", "only a trusted client may send its own capabilities (own); a grant from the operator's menu would do");
        say("profiled", own_part(), "broker_refused", "this client's profiles are written in its config, so it may not send its own capabilities (own); a grant from the operator's menu would do");
        say("widened", own_part(), "broker_refused", "this client's widen is written in its config, so it may not send its own capabilities (own); a grant from the operator's menu would do");
        // The shape.
        say("maker", json!([]), "broker_bad_request", "own must be a JSON object");
        say("maker", json!("own"), "broker_bad_request", "own must be a JSON object");
        say("maker", json!({"upstreams": {}, "grants": {}}), "broker_bad_request", "own may only contain upstreams, capabilities and keys");
        say("maker", json!({"keys": []}), "broker_bad_request", "own's upstreams, capabilities and keys must each be a JSON object, or absent");
        let nine = |from: usize| (from..from + 9).map(|i| (format!("own.c{i}"), json!({"upstream": "search"}))).collect::<serde_json::Map<String, Value>>();
        say("maker", json!({"capabilities": nine(0)}), "broker_bad_request", "own may name at most 8 upstreams and at most 8 capabilities");
        say("maker", json!({"upstreams": {"a": {}, "b": {}, "c": {}, "d": {}, "e": {}, "f": {}, "g": {}, "h": {}, "i": {}}}), "broker_bad_request", "own may name at most 8 upstreams and at most 8 capabilities");
        // (The gateway's rule is over the whole name, with no prefix (proposal 0016, `R-86`):
        // `search`, `own.x` and `own..a` are names it takes, so the broker takes them too.)
        for name in ["", "Search", "own.Search", "own.a b", "own.a/b", "own.é", "-a", &"a".repeat(65)] {
            say("maker", json!({"capabilities": {name: {}}}), "broker_bad_request", "each capability in own must be named as a grant is (^[a-z0-9][a-z0-9._-]{0,63}$)");
        }
        for name in ["search", "own", "own.x", "own..a", "git.fetch", &"a".repeat(64)] {
            assert!(take("maker", json!({"capabilities": {name: {}}})).is_ok(), "{name}");
        }
        say("maker", json!({"keys": {"nowhere": "v1"}}), "broker_bad_request", "each name in own's keys must name an upstream of own's upstreams");
        // 48 KiB as the broker writes it, compact: one byte more is refused, and the sentence says
        // what is measured (the request may carry the part in any whitespace: the limit is on
        // the compact form, as `tests/own.rs` shows).
        let with_padding = |n: usize| {
            let mut v = own_part();
            v["upstreams"]["search"]["padding"] = json!("a".repeat(n));
            v
        };
        let bare = serde_json::to_vec(&with_padding(0)).unwrap().len();
        let at_most = with_padding(OWN_MAX - bare);
        assert_eq!(serde_json::to_vec(&at_most).unwrap().len(), OWN_MAX);
        assert!(take("maker", at_most).unwrap().is_some(), "48 KiB exactly is taken");
        let over = with_padding(OWN_MAX - bare + 1);
        assert_eq!(serde_json::to_vec(&over).unwrap().len(), OWN_MAX + 1);
        say("maker", over, "broker_too_large", OWN_TOO_BIG);
        // Taken: nothing of it stays in the body, and what is held prints a fixed word.
        let mut m = json!({"profile": "github", "own": own_part()}).as_object().unwrap().clone();
        let held = take_own(&c.clients["maker"], &mut m).unwrap().unwrap();
        assert_eq!(m, json!({"profile": "github"}).as_object().unwrap().clone());
        assert_eq!(held.get(), &own_part());
        assert_eq!(format!("{held:?}"), "OwnBody(..)");
        assert!(!format!("{held:?}").contains("search"), "a name, a host, a path or a key is never in a Debug line");
        assert_eq!(own_names(held.get()), ["own.search"]);
        // Absent: none, and nothing judged.
        let mut m = json!({"profile": "github"}).as_object().unwrap().clone();
        assert!(take_own(&c.clients["bot"], &mut m).unwrap().is_none());
        // A create's fields list `own`, though `plan_create` never sees it: `take_own` runs first.
        assert!(CREATE_FIELDS.contains(&"own"));
    }

    #[test]
    fn own_multiline_key_is_carried_and_part_limit_remains() {
        let config = Config::parse(OWN).unwrap();
        let key = format!("{}\n{}", "a".repeat(4095), "b".repeat(4096));
        assert_eq!(key.len(), 8192);
        let part = json!({"upstreams": {"gh": {"kind": "github_app"}}, "capabilities": {}, "keys": {"gh": key}});
        let mut body = json!({"own": part}).as_object().unwrap().clone();
        let held = take_own(&config.clients["maker"], &mut body).unwrap().unwrap();
        assert_eq!(held.get()["keys"]["gh"].as_str().unwrap().as_bytes(), key.as_bytes());
        let oversized = json!({"upstreams": {"gh": {}}, "keys": {"gh": "x".repeat(OWN_MAX)}});
        let error = check_own(&oversized).unwrap_err();
        assert_eq!((error.code, error.message.as_str()), ("broker_too_large", OWN_TOO_BIG));
    }

    #[test]
    fn own_names_are_sorted_and_nothing_else() {
        let v = json!({"upstreams": {"z": {}, "a": {}}, "capabilities": {"own.z": {}, "own.a": {}, "own.m": {}}, "keys": {}});
        assert_eq!(own_names(&v), ["own.a", "own.m", "own.z"]);
        assert_eq!(own_names(&json!({})), Vec::<String>::new());
        assert_eq!(own_names(&json!({"capabilities": []})), Vec::<String>::new());
        for (name, ok) in [("own.search", true), ("own.a-b_2", true), ("own.a.b", true), (&format!("own.{}", "a".repeat(60)), true), ("search", true), ("own", true), ("own.", true), ("git.fetch", true), ("Own.search", false), ("own.Search", false), ("own.a b", false), (&format!("own.{}", "a".repeat(61)), false), ("", false)] {
            assert_eq!(own_name_ok(name), ok, "{name:?}");
        }
    }

    /// A create's names where its own part has them (proposal 0016, `R-88`): the default grant
    /// set never selects one, and a `narrow` or a `limits` that names one is refused in one fixed
    /// sentence, by the part and never by the name's spelling.
    #[test]
    fn a_create_reads_a_name_its_own_part_has_as_the_clients() {
        let text = format!(
            "{CFG}\n\
            [clients.assistant.grants.\"gh.read\"]\n\
            [clients.assistant.grants.\"gh.write\"]\n\
            [clients.assistant.grant_sets]\n\
            read = [\"gh.read\"]\n"
        );
        let mut c = Config::parse(&text).unwrap();
        let plan = |c: &Config, body: Value, own: &[&str]| {
            let own: Vec<String> = own.iter().map(|s| s.to_string()).collect();
            plan_create(c, "assistant", &secrets(), body.as_object().unwrap(), &own)
        };
        // With no default set, a create with no list grants no menu capability, whatever its part has.
        assert_eq!(plan(&c, json!({}), &["gh.read"]).unwrap().grants, Vec::<String>::new());
        // The default set selects the menu's alone: one that has a name of the part is refused.
        c.clients.get_mut("assistant").unwrap().default_grant_set = Some("read".into());
        assert_eq!(plan(&c, json!({}), &["tracker.read"]).unwrap().grants, ["gh.read"]);
        let e = plan(&c, json!({}), &["gh.read"]).unwrap_err();
        assert_eq!((e.code, e.message.as_str()), ("broker_refused", OWN_IN_GRANT_SET));
        // Written out, the name is the client's, and the menu's of that name is not granted.
        assert_eq!(plan(&c, json!({"grants": ["gh.read", "gh.write"]}), &["gh.read"]).unwrap().grants, ["gh.write"]);
        // A narrow or a limits of a name the part has: refused, as the client's; of a menu grant: as before.
        for field in ["narrow", "limits"] {
            let value = if field == "narrow" { json!({"gh.read": {}}) } else { json!({"gh.read": {"per_minute": 1}}) };
            let e = plan(&c, json!({"grants": ["gh.read"], field: value.clone()}), &["gh.read"]).unwrap_err();
            assert_eq!((e.code, e.message.as_str()), ("broker_refused", OWN_NARROWED), "{field}");
            let e = plan(&c, json!({"grants": ["gh.write"], field: {"own.x": {}}}), &[]).unwrap_err();
            assert_ne!(e.message, OWN_NARROWED, "{field}: a name's spelling decides nothing");
        }
    }

    /// The `where` of a refused part is passed on only in the gateway's forms, as the runner
    /// takes them.
    #[test]
    fn an_own_refusal_s_place_is_judged_by_the_gateway_s_forms() {
        for (s, ok) in [
            ("part", true),
            ("upstream search", true),
            ("key (name)", true),
            ("upstream (name)", true),
            ("capability own.x", true),
            ("capability (name)", true),
            ("capability own.x.y", true),
            ("key search", true),
            ("", false),
            ("Part", false),
            ("part ", false),
            ("part: untrusted", false),
            ("upstream", false),
            ("upstream ", false),
            ("upstream Search", false),
            ("upstream own.x", false),
            ("key a.b", false),
            ("capability git.push", true),
            ("capability Own.X", false),
            ("capability (name): x", false),
            ("principal", false),
            ("credential search", false),
            ("upstream  search", false),
            ("part part", false),
            ("upstream a/b?c=https://x.example", false),
        ] {
            assert_eq!(own_place_ok(s), ok, "{s:?}");
        }
        for (s, ok) in [("search", true), ("a-b_2", true), ("", false), ("Search", false), ("own.x", false), ("a.b", false), ("-a", false), ("-", false), ("(name)", false), (&"a".repeat(64).to_string(), true), (&"a".repeat(65).to_string(), false)] {
            assert_eq!(valid_plain_name(s), ok, "{s:?}");
        }
    }

    /// The broker has no dependency on the gateway or the runner crate: its closed words for a
    /// refused own part are a copy (`error::own_word`), the menu's rule for a plain name is a
    /// copy (`valid_plain_name`), and the runner's body limit is one (`runner::BODY_MAX`). This
    /// reads their sources and holds them together, with the three shapes the gateway words a
    /// refusal in (as the runner's own test does, `own_words_and_forms_are_the_gateway_s_own`).
    /// When either changes any of them, this fails before the broker passes on a form of its
    /// own invention, or sends a body the runner refuses.
    #[test]
    fn own_words_and_forms_are_the_gateway_s_own() {
        let src = |rel: &str| {
            std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../{rel}")))
                .unwrap_or_else(|e| panic!("{rel}: {e}"))
        };
        let own = src("crates/cap-gateway/src/own.rs");
        let mut consts = std::collections::BTreeMap::new();
        for line in own.lines() {
            let line = line.trim();
            if let Some((name, value)) = line.strip_prefix("pub const ").and_then(|l| l.split_once(": &str = ")) {
                let value = value.trim().trim_end_matches(';').trim_matches('"');
                consts.insert(name.trim().to_string(), value.to_string());
            }
        }
        let words_line = own.lines().map(str::trim).find(|l| l.starts_with("pub const WORDS: ")).expect("the gateway's WORDS");
        let list = words_line.rsplit_once('[').unwrap().1.trim_end_matches("];");
        let gateway: Vec<&str> = list.split(',').map(|w| consts[w.trim()].as_str()).collect();
        let mut mine = crate::error::own_word::ALL.to_vec();
        mine.sort_unstable();
        let mut theirs = gateway.clone();
        theirs.sort_unstable();
        assert_eq!(mine, theirs, "error::own_word::ALL is a copy of the gateway's own::WORDS");
        assert!(own.contains(&format!("pub const MOST: usize = {OWN_MOST};")), "the most is the gateway's");
        for shape in ["own: part: {word}", "own: {kind} {name}: {word}", "own: {kind} (name): {word}"] {
            assert!(own.contains(&format!("\"{shape}\"")), "the gateway words a refusal as `{shape}` no more");
        }
        let menu = src("crates/cap-gateway/src/config.rs");
        assert!(menu.contains("pub(crate) fn valid_plain_name(") && menu.contains("matches!(c, b'_' | b'-')"), "the menu's rule for a plain name is copied as valid_plain_name");
        assert!(menu.contains("pub fn valid_cap_name(") && menu.contains("matches!(c, b'.' | b'_' | b'-')"), "the menu's rule for a capability's name is copied as config::valid_cap_name");
        let runner_api = src("crates/runner/src/api.rs");
        assert!(runner_api.contains("pub const BODY_MAX: usize = 64 * 1024;") && crate::runner::BODY_MAX == 64 * 1024, "runner::BODY_MAX is the runner's own");
        // And the headroom above the part's own cap is the broker's to state: 48 KiB under the
        // runner's 64 KiB leaves 16 KiB for the rest of a create's body, less its overheads.
        assert_eq!(OWN_MAX + 16 * 1024, crate::runner::BODY_MAX);
    }
}
