//! The gateway's config: the **menu** (docs/cap.md, *The menu*; proposal 0005, `R-15`).
//!
//! A capability does not exist unless it is here, with a ceiling on every
//! count and size (`P-17`). A grant names a capability of the menu, and its
//! limits are at or under the ceiling: a grant above one is refused when it
//! is registered, never clamped.
//!
//! Every table refuses a key it does not know, so a misspelt limit is an
//! error and not a limit that is silently off.
//!
//! A ceiling need not be written whole: each key left out takes its
//! capability's **kind's default** ([`CapKind::default_ceiling`]; the owner's
//! decision of 2026-12-06), so a capability with no `ceiling` holds its
//! kind's, and a partial one the rest of it. A default is a security limit,
//! never "unlimited"; an operator may lower or raise any key, one at a time,
//! and `--check-config` prints, per capability, the ceiling in force and the
//! keys that took the default.
//!
//! One ceiling keeps the meaning it had before that decision
//! ([`CeilingSpec::resolve`]): one that gives the four keys that were required
//! then (`per_day`, `concurrent`, `body_max_bytes`, `response_max_bytes`) and
//! leaves `per_minute` out has no minute's limit, as it had none. Any other
//! that leaves `per_minute` out takes the kind's number.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::body::BodyRules;
use crate::gitpkt::{self, PushPolicy};
use crate::outbound::Base;
use crate::own;
use crate::path;
use crate::route::Template;
use crate::scope::{self, RepoSet, Rules};

/// The most a request body may be: the capability front's own cap on a
/// guest's request (`crates/cap-front`, `BODY_MAX`).
pub const BODY_CEILING: u64 = 16 << 20;
/// The most a response may be configured to be.
pub const RESPONSE_CEILING: u64 = 1 << 30;
/// The most a ceiling's `max_secs` may say, in seconds: the ceiling check's maximum,
/// and the own table's default for the key (HS-203, the owner's decision of 2026-12-19).
pub const MAX_SECS: i64 = 3600;
/// The most a grant's scope may be, as the compact ASCII JSON that travels
/// in `Capability-Scope` (`H-17`).
pub const SCOPE_MAX: usize = 4096;
/// The most a capability's description may be.
pub const DESCRIPTION_MAX: usize = 512;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The private audit and the daily counts (`0600`, this user's alone).
    pub db_path: PathBuf,
    /// Prometheus text, on loopback only.
    #[serde(default)]
    pub metrics_listen: Option<SocketAddr>,
    /// A directory of `*.toml` fragments, each adding `[upstreams.*]` and
    /// `[capabilities.*]` tables: how a tool that lives elsewhere ships its
    /// own menu entry. Read by [`Config::load`], before this struct is made.
    #[serde(default)]
    pub conf_dir: Option<PathBuf>,
    pub listen: Listen,
    #[serde(default)]
    pub audit: AuditCfg,
    #[serde(default)]
    pub upstreams: BTreeMap<String, Upstream>,
    #[serde(default)]
    pub capabilities: BTreeMap<String, Capability>,
    /// Callers on the host: a socket each, the peer's uid checked.
    #[serde(default)]
    pub host_callers: BTreeMap<String, CallerCfg>,
    /// What a trusted client's own capabilities may reach (proposal 0013, stage 1).
    #[serde(default)]
    pub own: OwnCfg,
    /// What a valid config still wants an operator to see, as `--check-config`
    /// prints it and the start logs it.
    #[serde(skip)]
    pub warnings: Vec<String>,
}

/// Own capabilities (proposal 0013): `http` upstreams and `http_route` capabilities
/// that a trusted client sends with its sandbox's registration, each call made
/// with a key of the client's own (`crate::own`). The table and its one key are
/// the owner's decision of 2026-12-18.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnCfg {
    /// Root of operator-created per-client socket directories, if enabled.
    #[serde(default)]
    pub sockets: Option<PathBuf>,
    /// Off: every own upstream is `https`, to a name, at public addresses only,
    /// as the menu's are without `allow_private`. On: an own upstream may be plain
    /// `http` and on this host or its network. For a service of the operator's own,
    /// and for tests. `--check-config` and the start both warn.
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub ceiling: OwnCeiling,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnCeiling {
    pub per_minute: Option<u64>,
    pub concurrent: Option<u32>,
    pub body_max_bytes: Option<u64>,
    pub response_max_bytes: Option<u64>,
    pub max_secs: Option<u64>,
}

impl OwnCeiling {
    pub fn resolve(self, kind: CapKind) -> Ceiling {
        let mut d = kind.default_own_ceiling();
        d.per_minute = self.per_minute;
        d.concurrent = self.concurrent.unwrap_or(d.concurrent);
        d.body_max_bytes = self.body_max_bytes.unwrap_or(d.body_max_bytes);
        d.response_max_bytes = self.response_max_bytes.unwrap_or(d.response_max_bytes);
        d.max_secs = self.max_secs.unwrap_or(d.max_secs);
        d
    }
    pub fn report(self) -> String {
        let c = self.resolve(CapKind::HttpApi);
        format!("own.ceiling: per_minute = {}, concurrent = {}, body_max_bytes = {}, response_max_bytes = {}, max_secs = {}", c.per_minute.map_or_else(|| "none".into(), |n| n.to_string()), c.concurrent, c.body_max_bytes, c.response_max_bytes, c.max_secs)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    /// Where every guest's capability front connects (`0666`: the peer's
    /// uid is the identity, not the file's mode).
    pub front_sock: PathBuf,
    /// The runner's registration socket (`0600`, and the peer's uid checked).
    pub register_sock: PathBuf,
    /// The one uid that may register slots: the runner's.
    #[serde(default)]
    pub runner_uid: UidSpec,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCfg {
    #[serde(default = "thirty")]
    pub retention_days: u32,
}

impl Default for AuditCfg {
    fn default() -> Self {
        AuditCfg { retention_days: 30 }
    }
}

fn thirty() -> u32 {
    30
}

fn sixty() -> u64 {
    60
}

pub(crate) fn github_api() -> String {
    "https://api.github.com".into()
}

pub(crate) fn github_git() -> String {
    "https://github.com".into()
}

fn main_and_master() -> Vec<String> {
    vec!["refs/heads/main".into(), "refs/heads/master".into()]
}

/// Where a capability's calls go, and the one place a credential is named.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Upstream {
    /// A tool on this host (`backend`). It holds its own credentials.
    Unix {
        socket: PathBuf,
        /// The longest wait for the tool's response head.
        #[serde(default = "sixty")]
        timeout_secs: u64,
    },
    /// An HTTP API, with a credential of the gateway's attached (`http_route`).
    Http {
        /// `https://host[:port][/prefix]`. Plain `http://` and an address
        /// in place of a name need `allow_private`.
        base: String,
        #[serde(default)]
        auth: Option<Auth>,
        #[serde(default = "sixty")]
        timeout_secs: u64,
        /// Off: `https` only, and every address the name resolves to must
        /// pass the address rule (`hostside-addr`: global unicast, and none of
        /// this host's own). On: none of that. For a service on this host
        /// or its own network, and for tests.
        #[serde(default)]
        allow_private: bool,
        /// Roots that replace the public ones for this upstream.
        #[serde(default)]
        ca_file: Option<PathBuf>,
        /// The `user-agent` every call to this upstream leaves with. Default:
        /// `hostside-gateway`. The operator's alone: an own upstream has no such key.
        #[serde(default)]
        user_agent: Option<String>,
    },
    /// GitHub, as an App: a token is minted for each call's one repository
    /// with the capability's permissions and no others (`H-19`).
    GithubApp {
        app_id: u64,
        /// Each owner (lowercase) the App acts for, to its installation's
        /// id. An owner not here is refused: there is no default.
        installations: BTreeMap<String, u64>,
        private_key_file: PathBuf,
        #[serde(default = "github_api")]
        api_base: String,
        #[serde(default = "github_git")]
        git_base: String,
        #[serde(default)]
        allow_private: bool,
        #[serde(default)]
        ca_file: Option<PathBuf>,
        #[serde(default = "sixty")]
        timeout_secs: u64,
    },
}

/// A credential that does not change: a file of this user's alone, read at
/// the start and on `SIGHUP`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Auth {
    /// `Authorization: Bearer <the file's line>`.
    BearerFile { file: PathBuf },
    /// `<header>: <the file's line>`.
    HeaderFile { header: String, file: PathBuf },
    /// `Authorization: Basic base64(<the file's line>)`, the line being `user:password`.
    BasicFile { file: PathBuf },
}

impl Auth {
    pub fn file(&self) -> &Path {
        match self {
            Auth::BearerFile { file } | Auth::HeaderFile { file, .. } | Auth::BasicFile { file } => file,
        }
    }

    /// The header a credential goes in where the menu names it (`header_file`).
    /// `None` for the two that go in `Authorization`, which no caller's header may
    /// ever be ([`check_allow_headers`]).
    pub fn header(&self) -> Option<&str> {
        match self {
            Auth::HeaderFile { header, .. } => Some(header),
            _ => None,
        }
    }
}

/// The menu's rule for the header a credential goes in: a token of at most 64
/// bytes, and not one a request is rerouted or hidden by ([`never_forwarded`]).
/// `authorization` itself is taken, as `bearer_file` goes there too.
pub fn credential_header_ok(header: &str) -> bool {
    let h = header.to_ascii_lowercase();
    let token = !h.is_empty() && h.len() <= 64 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    token && !(never_forwarded(&h) && h != "authorization")
}

/// A capability of the menu.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)] // the menu mirrors the config's shapes; boxing the large variant would ripple through every match
pub enum Capability {
    /// A call to a tool on this host, the caller's identity stamped on it.
    Backend {
        upstream: String,
        /// One line for a caller that asks `GET /_grants` what it holds.
        #[serde(default)]
        description: Option<String>,
        methods: Vec<String>,
        /// The paths under `/call/<name>` a caller may ask for, matched on
        /// whole segments. `"/"` is every path.
        allow_prefixes: Vec<String>,
        /// Any query string passes. Off by default: none does.
        #[serde(default)]
        allow_query: bool,
        /// Or these keys alone.
        #[serde(default)]
        allow_query_keys: Vec<String>,
        /// Left out whole, or key by key: the kind's default fills it in.
        #[serde(default)]
        ceiling: CeilingSpec,
    },
    /// Every path under a prefix of an HTTP API, the gateway's credential
    /// attached and the caller's never: `http_route`'s treatment of headers
    /// and the credential, `backend`'s matching of paths. The boundary is
    /// the API key's own scope, not the menu's.
    HttpApi {
        upstream: String,
        #[serde(default)]
        description: Option<String>,
        methods: Vec<String>,
        /// As a `backend`'s: whole segments, `"/"` is every path.
        allow_prefixes: Vec<String>,
        /// As a `backend`'s: any query passes. Off by default.
        #[serde(default)]
        allow_query: bool,
        #[serde(default)]
        allow_query_keys: Vec<String>,
        /// As an `http_route`'s: the caller's headers that go on. No other does.
        #[serde(default)]
        allow_headers: Vec<String>,
        #[serde(default)]
        ceiling: CeilingSpec,
    },
    /// One operation of an HTTP API: a path template, with the gateway's
    /// credential attached and the caller's never.
    HttpRoute {
        upstream: String,
        #[serde(default)]
        description: Option<String>,
        methods: Vec<String>,
        /// `/repos/{owner}/{repo}/pulls`: a call's path matches it segment
        /// for segment (`crate::route`).
        path_template: String,
        /// On a `github_app` upstream: which placeholders name the
        /// repository a token is minted for.
        #[serde(default)]
        github_owner_placeholder: Option<String>,
        #[serde(default)]
        github_repo_placeholder: Option<String>,
        /// On a `github_app` upstream: the token's permissions, all of them.
        #[serde(default)]
        permissions: BTreeMap<String, String>,
        /// The caller's headers that go on. No other does.
        #[serde(default)]
        allow_headers: Vec<String>,
        #[serde(default)]
        allow_query_keys: Vec<String>,
        /// A ceiling on every grant's `scope.repos` (`K-24`).
        #[serde(default)]
        repos: Option<Vec<String>>,
        /// On a `github_app` upstream, the ownership rule (proposal 0006,
        /// `R-22`): the head branches that make a pull request the
        /// caller's. A grant may narrow it (`scope.branch_prefix`). It is
        /// required by either of the next two keys and means nothing alone.
        #[serde(default)]
        github_pull_head_prefix: Option<String>,
        /// Which placeholder names a pull request: a call is sent on only
        /// for one whose head is a branch under the prefix, which the
        /// gateway asks the code host about.
        #[serde(default)]
        github_pull_placeholder: Option<String>,
        /// Which key of the body names a new pull request's head branch:
        /// it is one under the prefix.
        #[serde(default)]
        github_pull_head_key: Option<String>,
        /// The body rules (proposal 0006, `R-23`; `crate::body`): the
        /// top-level keys a body may have, which every other body rule
        /// needs;
        #[serde(default)]
        body_keys: Option<Vec<String>>,
        /// those of them whose values hold no mention;
        #[serde(default)]
        no_mentions: Option<Vec<String>>,
        /// those whose value is one of a few strings;
        #[serde(default)]
        body_values: BTreeMap<String, Vec<String>>,
        /// and those that must be there.
        #[serde(default)]
        body_require: Option<Vec<String>>,
        #[serde(default)]
        ceiling: CeilingSpec,
    },
    /// `git push` to a repository, each ref judged before a byte is sent on (`H-18`).
    GitPush {
        upstream: String,
        #[serde(default)]
        description: Option<String>,
        permissions: BTreeMap<String, String>,
        #[serde(default)]
        repos: Option<Vec<String>>,
        /// Branches a push may write: `refs/heads/<branch_prefix>…`. Required
        /// (`Config::check`): there is no push to any branch.
        #[serde(default)]
        branch_prefix: Option<String>,
        #[serde(default)]
        allow_tags: bool,
        #[serde(default)]
        tag_prefix: Option<String>,
        #[serde(default)]
        allow_delete: bool,
        /// Whether a ref that exists may be moved. Off: a push may only create.
        #[serde(default)]
        allow_update_existing: bool,
        /// Never written, whatever else allows them.
        #[serde(default = "main_and_master")]
        protected_refs: Vec<String>,
        #[serde(default)]
        ceiling: CeilingSpec,
    },
    /// `git fetch` and `git clone` from a repository.
    GitFetch {
        upstream: String,
        #[serde(default)]
        description: Option<String>,
        permissions: BTreeMap<String, String>,
        #[serde(default)]
        repos: Option<Vec<String>>,
        #[serde(default)]
        ceiling: CeilingSpec,
    },
}

/// The kinds a capability comes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapKind {
    Backend,
    HttpApi,
    HttpRoute,
    GitPush,
    GitFetch,
}

impl CapKind {
    pub fn name(self) -> &'static str {
        match self {
            CapKind::Backend => "backend",
            CapKind::HttpApi => "http_api",
            CapKind::HttpRoute => "http_route",
            CapKind::GitPush => "git_push",
            CapKind::GitFetch => "git_fetch",
        }
    }

    /// The ceiling a capability of this kind holds for every key its `ceiling` leaves
    /// out: the owner's choice of 2026-12-06, strict rates and sizes a tool can work with,
    /// and the table docs/cap.md prints (*Each kind's default ceiling*): change both. A
    /// ceiling is a security limit: no key is unlimited by default, and `per_minute` is a
    /// number for every kind. An operator may lower or raise any key, one at a time.
    pub fn default_ceiling(self) -> Ceiling {
        match self {
            CapKind::Backend => Ceiling { per_day: 200, per_minute: Some(10), concurrent: 2, body_max_bytes: 64 << 10, response_max_bytes: 1 << 20, max_secs: 600 },
            CapKind::HttpApi | CapKind::HttpRoute => Ceiling { per_day: 50, per_minute: Some(5), concurrent: 2, body_max_bytes: 64 << 10, response_max_bytes: 1 << 20, max_secs: 600 },
            CapKind::GitPush => Ceiling { per_day: 100, per_minute: Some(10), concurrent: 2, body_max_bytes: 16 << 20, response_max_bytes: 1 << 20, max_secs: 600 },
            CapKind::GitFetch => Ceiling { per_day: 200, per_minute: Some(20), concurrent: 4, body_max_bytes: 2 << 20, response_max_bytes: 256 << 20, max_secs: 600 },
        }
    }

    /// Built-in own defaults before the operator's `[own] ceiling` is applied.
    /// Every kind takes the host's built-in maxima. `per_day` is never applied
    /// to an own capability.
    pub fn default_own_ceiling(self) -> Ceiling {
        Ceiling { per_day: self.default_ceiling().per_day, per_minute: None, concurrent: 64, body_max_bytes: BODY_CEILING, response_max_bytes: RESPONSE_CEILING, max_secs: MAX_SECS as u64 }
    }
}

/// A capability's `ceiling` as the menu gives it. The whole table may be left out, and
/// so may any key: each takes its kind's default ([`CapKind::default_ceiling`]), so a
/// capability with no `ceiling` holds its kind's, and `ceiling = { per_day = 50 }` holds
/// 50 a day and the default of the rest (the owner's decision of 2026-12-06).
///
/// One ceiling means what it meant before that decision ([`Self::resolve`]): the four
/// keys that were required then, `per_day`, `concurrent`, `body_max_bytes` and
/// `response_max_bytes`, given and `per_minute` left out, is a ceiling with no minute's
/// limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CeilingSpec {
    #[serde(default)]
    pub per_day: Option<u64>,
    /// Left out: none in a ceiling written whole as before 2026-12-06
    /// ([`Self::whole_as_before`]), the kind's number in any other.
    #[serde(default)]
    pub per_minute: Option<u64>,
    #[serde(default)]
    pub concurrent: Option<u32>,
    /// For a `git_push`, the most a push may be, pack and all: `pack_max_bytes` is the same key.
    #[serde(alias = "pack_max_bytes", default)]
    pub body_max_bytes: Option<u64>,
    #[serde(default)]
    pub response_max_bytes: Option<u64>,
    #[serde(default)]
    pub max_secs: Option<i64>,
}

impl CeilingSpec {
    /// Whether the ceiling gives the four keys that were required before 2026-12-06
    /// (`per_day`, `concurrent`, the body or pack key, `response_max_bytes`): one
    /// written whole under the old rule, whatever it says of `per_minute`.
    pub fn whole_as_before(&self) -> bool {
        self.per_day.is_some() && self.concurrent.is_some() && self.body_max_bytes.is_some() && self.response_max_bytes.is_some()
    }

    /// The ceiling in force for a capability of `kind`: each key as given, and the
    /// kind's default for the rest. One exception, so that a config written before
    /// 2026-12-06 keeps its meaning: a ceiling that gives the four keys required then
    /// and leaves `per_minute` out has no minute's limit, as it had none.
    pub fn resolve(&self, kind: CapKind) -> Ceiling {
        self.resolve_from(kind.default_ceiling())
    }

    /// As [`Self::resolve`], filling from the own table ([`CapKind::default_own_ceiling`]):
    /// what a capability a client supplies (one in a sandbox's own part) holds for the keys
    /// its `ceiling` leaves out, a written key winning as for the menu's. The reading of a
    /// ceiling written whole as before 2026-12-06 never applies here: it needs `per_day`,
    /// which an own capability refuses, so a `per_minute` left out is no minute's limit,
    /// the own table's.
    pub fn resolve_own(&self, kind: CapKind) -> Ceiling {
        self.resolve_from(kind.default_own_ceiling())
    }

    /// Resolve an own definition against the operator's ceiling and retain each key's source.
    pub fn resolve_own_on(&self, kind: CapKind, host: OwnCeiling) -> (Ceiling, LimitSources) {
        (self.resolve_from(host.resolve(kind)), LimitSources::own(self))
    }

    /// The filling both [`Self::resolve`] and [`Self::resolve_own`] do, from `d`.
    pub(crate) fn resolve_from(&self, d: Ceiling) -> Ceiling {
        let per_minute = match self.per_minute {
            Some(m) => Some(m),
            None if self.whole_as_before() => None,
            None => d.per_minute,
        };
        Ceiling {
            per_day: self.per_day.unwrap_or(d.per_day),
            per_minute,
            concurrent: self.concurrent.unwrap_or(d.concurrent),
            body_max_bytes: self.body_max_bytes.unwrap_or(d.body_max_bytes),
            response_max_bytes: self.response_max_bytes.unwrap_or(d.response_max_bytes),
            max_secs: self.max_secs.and_then(|v| u64::try_from(v).ok()).unwrap_or(d.max_secs),
        }
    }

    /// The keys that were left out and took the kind's default, in the order a ceiling
    /// is written. A push's `body_max_bytes` is named as its menus name it there. A
    /// `per_minute` left out of a ceiling written whole as before 2026-12-06 takes nothing
    /// ([`Self::resolve`]), so it is not here.
    pub fn defaulted(&self, kind: CapKind) -> Vec<&'static str> {
        let mut keys = Vec::new();
        if self.per_day.is_none() {
            keys.push("per_day");
        }
        if self.per_minute.is_none() && !self.whole_as_before() {
            keys.push("per_minute");
        }
        if self.concurrent.is_none() {
            keys.push("concurrent");
        }
        if self.body_max_bytes.is_none() {
            keys.push(if kind == CapKind::GitPush { "pack_max_bytes" } else { "body_max_bytes" });
        }
        if self.response_max_bytes.is_none() {
            keys.push("response_max_bytes");
        }
        if self.max_secs.is_none() {
            keys.push("max_secs");
        }
        keys
    }

    /// `--check-config`'s line for one capability (`at` is `capabilities.<name>`): the
    /// ceiling in force, and which of its keys came from the kind's default. A `per_minute`
    /// of `none` is one left out of a ceiling written whole as before 2026-12-06.
    pub fn report(&self, at: &str, kind: CapKind) -> String {
        let c = self.resolve(kind);
        let body = if kind == CapKind::GitPush { "pack_max_bytes" } else { "body_max_bytes" };
        let minute = c.per_minute.map_or_else(|| "none".to_string(), |m| m.to_string());
        let from = self.defaulted(kind);
        let from = if from.is_empty() { "none".to_string() } else { from.join(", ") };
        format!(
            "{at}: ceiling in force: per_day = {}, per_minute = {minute}, concurrent = {}, {body} = {}, response_max_bytes = {}, max_secs = {}; from the {} default: {from}",
            c.per_day,
            c.concurrent,
            c.body_max_bytes,
            c.response_max_bytes,
            c.max_secs,
            kind.name()
        )
    }
}

impl From<Ceiling> for CeilingSpec {
    /// A ceiling written whole: nothing of it is a default. A `per_minute` of `None` is
    /// one left out of a ceiling that gives the four keys required before 2026-12-06, and
    /// stays none: for any `c` and `kind`, `CeilingSpec::from(c).resolve(kind)` is `c`.
    fn from(c: Ceiling) -> Self {
        CeilingSpec {
            per_day: Some(c.per_day),
            per_minute: c.per_minute,
            concurrent: Some(c.concurrent),
            body_max_bytes: Some(c.body_max_bytes),
            response_max_bytes: Some(c.response_max_bytes),
            max_secs: Some(c.max_secs as i64),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ceiling {
    pub per_day: u64,
    #[serde(default)]
    pub per_minute: Option<u64>,
    pub concurrent: u32,
    /// For a `git_push`, the most a push may be, pack and all: `pack_max_bytes` is the same key.
    #[serde(alias = "pack_max_bytes")]
    pub body_max_bytes: u64,
    pub response_max_bytes: u64,
    pub max_secs: u64,
}

/// A grant's limits as config or the runner gives them: each absent one is
/// the ceiling's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default)]
    pub per_day: Option<u64>,
    #[serde(default)]
    pub per_minute: Option<u64>,
    #[serde(default)]
    pub concurrent: Option<u32>,
    #[serde(default)]
    pub body_max_bytes: Option<u64>,
    #[serde(default)]
    pub response_max_bytes: Option<u64>,
}

/// The limits a grant holds once judged against its ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Effective {
    /// `None` for a trusted client's grant where neither the ceiling nor the grant
    /// writes a daily number (HS-159): `GET /_grants` leaves the key out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_day: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_minute: Option<u64>,
    pub concurrent: u32,
    pub body_max_bytes: u64,
    pub response_max_bytes: u64,
    /// The capability ceiling's `max_secs`: shown by `GET /_grants`, never a grant's to set.
    pub max_secs: u64,
}

/// A caller on the host, as `[host_callers.<name>]` gives it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerCfg {
    pub listen: CallerListen,
    #[serde(default)]
    pub grants: BTreeMap<String, Value>,
}

/// A host caller's listener: a socket, and the uid its peers must have.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerListen {
    pub path: PathBuf,
    pub uid: UidSpec,
}

/// A uid by number or by name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum UidSpec {
    Num(u32),
    Name(String),
}

impl Default for UidSpec {
    fn default() -> Self {
        UidSpec::Num(0)
    }
}

impl UidSpec {
    pub fn resolve(&self) -> Result<u32, String> {
        self.resolve_with(&host_user)
    }

    /// The uid, a name that is not a number looked up by `user`: this host's users
    /// ([`UidSpec::resolve`]), or whatever a caller that is not on the host gives
    /// (`hostside-check --off-host`).
    pub fn resolve_with(&self, user: &dyn Fn(&str) -> Result<u32, String>) -> Result<u32, String> {
        match self {
            UidSpec::Num(n) => Ok(*n),
            UidSpec::Name(name) => {
                if let Ok(n) = name.parse::<u32>() {
                    return Ok(n);
                }
                user(name)
            }
        }
    }
}

/// The effective uid of this process.
pub(crate) fn euid() -> u32 {
    // SAFETY: `geteuid` takes no argument, touches no memory and cannot fail.
    unsafe { libc::geteuid() }
}

/// An error of reading a file of the menu's, and for a "Permission denied" which uid tried and
/// who reads it in service: the gateway, as its own user (`User=` in
/// deploy/hostside-gateway.service). The same shape as the runner's `path_error`
/// (hostside_runner::config::access_error), whose test in crates/check holds the two together.
pub fn access_error(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        format!(
            "{e}: this check ran as uid {}; in service the gateway (its own user) reads it, so run the check as that user",
            euid()
        )
    } else {
        e.to_string()
    }
}

/// The name as `getpwnam_r` takes it: what is refused here is refused from the text alone, with
/// no look at the host (`hostside-check --off-host` asks it of a name it does not look up).
pub fn user_cstring(name: &str) -> Result<std::ffi::CString, String> {
    std::ffi::CString::new(name).map_err(|_| format!("user {name:?}: a NUL in it"))
}

/// A user of this host by name (`getpwnam_r`).
fn host_user(name: &str) -> Result<u32, String> {
    let c = user_cstring(name)?;
    // SAFETY: `passwd` is plain data, for which all zeroes is a value.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 16 << 10];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `c` is a NUL-ended string, and `pw`, `buf` and `out` outlive the call, which writes within `buf`'s length.
    let r = unsafe { libc::getpwnam_r(c.as_ptr(), &mut pw, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut out) };
    if r != 0 || out.is_null() {
        return Err(format!("user {name:?}: no such user"));
    }
    Ok(pw.pw_uid)
}

/// Why a grant was refused: closed words, for the answer to the runner and
/// for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantError {
    UnknownCapability,
    BadGrant,
    BadScope,
    ScopeTooLarge,
    BadLimits,
    OverCeiling,
}

impl GrantError {
    pub fn word(self) -> &'static str {
        match self {
            GrantError::UnknownCapability => "unknown_capability",
            GrantError::BadGrant => "bad_grant",
            GrantError::BadScope => "bad_scope",
            GrantError::ScopeTooLarge => "scope_too_large",
            GrantError::BadLimits => "bad_limits",
            GrantError::OverCeiling => "over_ceiling",
        }
    }
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitSource { Menu, Definition, Host, Sandbox, Caller }
impl LimitSource {
    pub fn words(self) -> &'static str {
        match self { Self::Menu => "this capability's ceiling on the host's menu", Self::Definition => "the limit its definition asks for", Self::Host => "this host's limit for a client's own capabilities", Self::Sandbox => "this sandbox's own limit", Self::Caller => "this caller's own limit" }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitSources { pub per_minute: LimitSource, pub concurrent: LimitSource, pub body: LimitSource, pub response: LimitSource, pub time: LimitSource }
impl LimitSources {
    pub fn menu() -> Self { Self { per_minute: LimitSource::Menu, concurrent: LimitSource::Menu, body: LimitSource::Menu, response: LimitSource::Menu, time: LimitSource::Menu } }
    pub fn own(spec: &CeilingSpec) -> Self {
        let source = |written| if written { LimitSource::Definition } else { LimitSource::Host };
        Self { per_minute: source(spec.per_minute.is_some()), concurrent: source(spec.concurrent.is_some()), body: source(spec.body_max_bytes.is_some()), response: source(spec.response_max_bytes.is_some()), time: source(spec.max_secs.is_some()) }
    }
}

/// A grant judged: its limits, and its scope as the header will carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub limits: Effective,
    pub scope: Value,
    /// `None` for an empty scope: no header is sent for it.
    pub scope_header: Option<String>,
    /// What the gateway itself enforces of the scope (`crate::scope`).
    pub rules: Rules,
    pub sources: LimitSources,
}

impl Ceiling {
    /// A grant's `{scope, limits}` against this ceiling. Both keys may be
    /// absent; nothing else may be present.
    pub fn judge(&self, grant: &Value) -> Result<Grant, GrantError> {
        self.judge_day(grant, Some(self.per_day))
    }

    /// As [`Self::judge`], with the daily number a grant is held to: the ceiling's
    /// for everyone, and for a trusted client the one the menu WROTE, or none.
    pub fn judge_day(&self, grant: &Value, day: Option<u64>) -> Result<Grant, GrantError> {
        let obj = grant.as_object().ok_or(GrantError::BadGrant)?;
        if obj.keys().any(|k| k != "scope" && k != "limits") {
            return Err(GrantError::BadGrant);
        }
        let scope = match obj.get("scope") {
            None => Value::Object(Default::default()),
            Some(v) if v.is_object() => v.clone(),
            Some(_) => return Err(GrantError::BadScope),
        };
        let scope_header = if scope.as_object().is_some_and(|m| m.is_empty()) {
            None
        } else {
            let text = ascii_json(&scope);
            if text.len() > SCOPE_MAX {
                return Err(GrantError::ScopeTooLarge);
            }
            Some(text)
        };
        let limits: Limits = match obj.get("limits") {
            None => Limits::default(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|_| GrantError::BadLimits)?,
        };
        fn pick<T: Copy + PartialOrd + From<u8>>(asked: Option<T>, ceiling: T) -> Result<T, GrantError> {
            match asked {
                None => Ok(ceiling),
                Some(v) if v < T::from(1) => Err(GrantError::BadLimits),
                Some(v) if v > ceiling => Err(GrantError::OverCeiling),
                Some(v) => Ok(v),
            }
        }
        let per_minute = match (limits.per_minute, self.per_minute) {
            (None, c) => c,
            (Some(0), _) => return Err(GrantError::BadLimits),
            (Some(v), Some(c)) if v > c => return Err(GrantError::OverCeiling),
            (Some(v), _) => Some(v),
        };
        Ok(Grant {
            limits: Effective {
                per_day: match day {
                    Some(c) => Some(pick(limits.per_day, c)?),
                    None => match limits.per_day {
                        Some(0) => return Err(GrantError::BadLimits),
                        v => v,
                    },
                },
                per_minute,
                concurrent: pick(limits.concurrent, self.concurrent)?,
                body_max_bytes: pick(limits.body_max_bytes, self.body_max_bytes)?,
                response_max_bytes: pick(limits.response_max_bytes, self.response_max_bytes)?,
                max_secs: self.max_secs,
            },
            scope,
            scope_header,
            rules: Rules::Free,
            sources: LimitSources::menu(),
        })
    }
}

/// Compact JSON in printable ASCII alone: what a header value may hold.
pub fn ascii_json(v: &Value) -> String {
    let text = serde_json::to_string(v).unwrap_or_else(|_| "{}".into());
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() && c != '\x7f' {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out
}

/// The broker's rule for a capability's name (`crates/broker/src/config.rs`,
/// `valid_cap_name`): the two must agree, or a grant could never be named.
pub fn valid_cap_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

pub(crate) fn valid_plain_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

const METHODS: [&str; 6] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];

/// The permissions a capability's token may hold, and at which levels: an
/// allowlist (the owner's decision, 2026-12-02, after an earlier review). Only repository permissions, which a token minted for one repository
/// holds for that repository alone: no `organization_*` permission is bounded
/// by the repository list. Nothing here can change what CI runs or reads
/// (`workflows`, `actions` write, `actions_variables`, `environments`), reach
/// secrets (`secrets`, `secret_scanning_alerts`), add a way out (`*_hooks`,
/// deploy keys), or forge a check (`checks`, `statuses` write). Adding one is
/// a change to this list, made on purpose.
const PERMISSIONS_ALLOWED: [(&str, &[&str]); 7] = [
    ("contents", &["read", "write"]),
    ("metadata", &["read"]),
    ("issues", &["read", "write"]),
    ("pull_requests", &["read", "write"]),
    ("checks", &["read"]),
    ("statuses", &["read"]),
    ("actions", &["read"]),
];

/// Headers a caller never sends on, whatever `allow_headers` says.
fn never_forwarded(h: &str) -> bool {
    matches!(
        h,
        "authorization" | "host" | "cookie" | "forwarded" | "expect" | "content-length" | "connection" | "keep-alive" | "te" | "trailer" | "upgrade"
            | "transfer-encoding" | "content-encoding" | "user-agent"
    ) || h.starts_with("proxy-")
        || h.starts_with("x-forwarded-")
        || crate::backend::str_names_capability(h)
        || h.starts_with("x-http-method")
        || h == "x-method-override"
        || REROUTING.contains(&h)
}

/// Headers some servers and proxies route a request by, in place of its own
/// path or host: a caller that set one could move a call off its template, or
/// a tool's request off its prefix, with the credential riding along.
pub(crate) const REROUTING: [&str; 7] = ["x-original-url", "x-rewrite-url", "x-override-url", "x-original-host", "x-host", "x-forwarded", "via"];

impl Capability {
    pub fn kind(&self) -> CapKind {
        match self {
            Capability::Backend { .. } => CapKind::Backend,
            Capability::HttpApi { .. } => CapKind::HttpApi,
            Capability::HttpRoute { .. } => CapKind::HttpRoute,
            Capability::GitPush { .. } => CapKind::GitPush,
            Capability::GitFetch { .. } => CapKind::GitFetch,
        }
    }

    /// The ceiling as the menu gave it, key by key.
    pub fn ceiling_spec(&self) -> &CeilingSpec {
        match self {
            Capability::Backend { ceiling, .. }
            | Capability::HttpApi { ceiling, .. }
            | Capability::HttpRoute { ceiling, .. }
            | Capability::GitPush { ceiling, .. }
            | Capability::GitFetch { ceiling, .. } => ceiling,
        }
    }

    /// The ceiling in force: each key as given, and the kind's default for the rest.
    pub fn ceiling(&self) -> Ceiling {
        self.ceiling_spec().resolve(self.kind())
    }

    /// The ceiling in force for a capability a client supplies (one in a sandbox's own
    /// part): each key as given, and the kind's OWN default for the rest
    /// ([`CapKind::default_own_ceiling`]). The menu's [`Self::ceiling`] is a different
    /// table for the same definition.
    pub fn ceiling_own(&self) -> Ceiling {
        self.ceiling_spec().resolve_own(self.kind())
    }

    /// `--check-config`'s line for this capability's ceiling.
    pub fn ceiling_report(&self, at: &str) -> String {
        self.ceiling_spec().report(at, self.kind())
    }

    pub fn upstream(&self) -> &str {
        match self {
            Capability::Backend { upstream, .. } | Capability::HttpApi { upstream, .. } | Capability::HttpRoute { upstream, .. } | Capability::GitPush { upstream, .. } | Capability::GitFetch { upstream, .. } => upstream,
        }
    }

    pub fn description(&self) -> Option<&str> {
        match self {
            Capability::Backend { description, .. }
            | Capability::HttpApi { description, .. }
            | Capability::HttpRoute { description, .. }
            | Capability::GitPush { description, .. }
            | Capability::GitFetch { description, .. } => description.as_deref(),
        }
    }

    /// The menu's own `repos`, as a ceiling on a grant's.
    pub fn repos_ceiling(&self) -> Option<RepoSet> {
        match self {
            Capability::Backend { .. } | Capability::HttpApi { .. } => None,
            Capability::HttpRoute { repos, .. } | Capability::GitPush { repos, .. } | Capability::GitFetch { repos, .. } => repos.as_deref().and_then(RepoSet::parse),
        }
    }

    /// An `http_route`'s body rules for one grant: none, for every other
    /// kind and for a route that lists no `body_keys`. `head_prefix` is
    /// what the grant holds the head of a new pull request to. A capability
    /// with `github_pull_head_key` has one for every grant
    /// (`scope::route_rules`); `crate::plan` sends nothing for one that
    /// came without.
    pub fn body_rules(&self, head_prefix: Option<&str>) -> BodyRules {
        match self {
            Capability::HttpRoute { body_keys: Some(keys), no_mentions, body_values, body_require, github_pull_head_key, .. } => BodyRules {
                keys: keys.clone(),
                no_mentions: no_mentions.clone().unwrap_or_default(),
                values: body_values.clone(),
                require: body_require.clone().unwrap_or_default(),
                head: github_pull_head_key.as_ref().zip(head_prefix).map(|(key, prefix)| (key.clone(), prefix.to_string())),
            },
            _ => BodyRules::default(),
        }
    }

    /// An `http_route`'s `github_pull_head_prefix`: the head branches that
    /// make a pull request the capability's, before any grant narrows it.
    pub fn head_prefix(&self) -> Option<&str> {
        match self {
            Capability::HttpRoute { github_pull_head_prefix, .. } => github_pull_head_prefix.as_deref(),
            _ => None,
        }
    }

    /// The placeholder that names a pull request, on an `http_route` whose
    /// calls are held to pull requests of their own.
    pub fn pull_placeholder(&self) -> Option<&str> {
        match self {
            Capability::HttpRoute { github_pull_placeholder, .. } => github_pull_placeholder.as_deref(),
            _ => None,
        }
    }

    /// The key of the body that names a new pull request's head.
    pub fn head_key(&self) -> Option<&str> {
        match self {
            Capability::HttpRoute { github_pull_head_key, .. } => github_pull_head_key.as_deref(),
            _ => None,
        }
    }

    /// A `git_push`'s policy as the menu gives it.
    pub fn push_policy(&self) -> Option<PushPolicy> {
        match self {
            Capability::GitPush { branch_prefix, allow_tags, tag_prefix, allow_delete, allow_update_existing, protected_refs, .. } => Some(PushPolicy {
                branch_prefix: branch_prefix.clone(),
                allow_tags: *allow_tags,
                tag_prefix: tag_prefix.clone(),
                allow_delete: *allow_delete,
                allow_update_existing: *allow_update_existing,
                protected_refs: protected_refs.clone(),
            }),
            _ => None,
        }
    }

    /// A grant against this capability: its limits against the ceiling, and
    /// its scope as this kind reads it. A `backend`'s scope is the tool's to
    /// read; for the other kinds the gateway enforces it, and a key it does
    /// not know is refused here (`crate::scope`).
    pub fn judge(&self, grant: &Value) -> Result<Grant, GrantError> {
        let mut judged = self.judge_for(grant, false)?;
        for source in [&mut judged.sources.per_minute, &mut judged.sources.concurrent, &mut judged.sources.body, &mut judged.sources.response] {
            if *source == LimitSource::Sandbox { *source = LimitSource::Caller; }
        }
        Ok(judged)
    }

    /// As [`Self::judge`] for a grant of a client that is `trusted` or not. A trusted
    /// client's daily count is the one the capability's ceiling WRITES, or none: the
    /// kind's default `per_day` does not apply to it (proposal 0014, `R-77`). Every
    /// other key is judged as for anyone.
    pub fn judge_for(&self, grant: &Value, trusted: bool) -> Result<Grant, GrantError> {
        let ceiling = self.ceiling();
        let day = if trusted { self.ceiling_spec().per_day } else { Some(ceiling.per_day) };
        let mut judged = ceiling.judge_day(grant, day)?;
        if let Some(limits) = grant.get("limits") {
            let source = LimitSource::Sandbox;
            if limits.get("per_minute").and_then(Value::as_u64).is_some_and(|n| ceiling.per_minute.is_none_or(|c| n < c)) { judged.sources.per_minute = source; }
            if limits.get("concurrent").and_then(Value::as_u64).is_some_and(|n| n < u64::from(ceiling.concurrent)) { judged.sources.concurrent = source; }
            if limits.get("body_max_bytes").and_then(Value::as_u64).is_some_and(|n| n < ceiling.body_max_bytes) { judged.sources.body = source; }
            if limits.get("response_max_bytes").and_then(Value::as_u64).is_some_and(|n| n < ceiling.response_max_bytes) { judged.sources.response = source; }
        }
        let ceiling = self.repos_ceiling();
        judged.rules = match self {
            Capability::Backend { .. } => Rules::Free,
            // No placeholder, no repository, no head prefix: any key of a scope is refused,
            // as for an `http_route` on an `http` upstream with a template of none.
            Capability::HttpApi { .. } => scope::route_rules(&judged.scope, &[], false, None, None)?,
            Capability::HttpRoute { path_template, github_repo_placeholder, .. } => {
                let names = Template::parse(path_template).map(|t| t.placeholders()).unwrap_or_default();
                scope::route_rules(&judged.scope, &names, github_repo_placeholder.is_some(), ceiling.as_ref(), self.head_prefix())?
            }
            Capability::GitPush { .. } => scope::git_rules(&judged.scope, self.push_policy().as_ref(), ceiling.as_ref())?,
            Capability::GitFetch { .. } => scope::git_rules(&judged.scope, None, ceiling.as_ref())?,
        };
        Ok(judged)
    }
}

impl Config {
    /// Reads `path`, folds in `conf_dir`'s fragments, and checks the whole.
    /// The file, the directory and every fragment must be root's or this
    /// user's, and writable by their owner alone: whoever writes the menu
    /// decides what every guest may ask.
    pub fn load(path: &Path) -> Result<Config, Vec<String>> {
        Self::load_for(path, euid())
    }

    /// [`Config::load`], with the user whose the files may be besides root:
    /// the gateway's own, as its service runs it. For a program of another
    /// user's that reads the file as the gateway would (`hostside-check`,
    /// as root, for whom the gateway's own file is another user's). Nothing
    /// else of the judgement changes.
    pub fn load_for(path: &Path, owner_uid: u32) -> Result<Config, Vec<String>> {
        let one = |s: String| vec![s];
        let text = read_owned(path, owner_uid).map_err(|e| {
            let gone = std::fs::metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
            one(if gone { format!("{e}{}", old_default_note(path)) } else { e })
        })?;
        let mut root: toml::Table = text.parse().map_err(|e| one(format!("{}: {e}", path.display())))?;
        if let Some(dir) = root.get("conf_dir").and_then(|v| v.as_str()).map(PathBuf::from) {
            owner_writable_only(&dir, owner_uid).map_err(one)?;
            fold_fragments(&mut root, &dir, &mut false, &|file| read_owned(file, owner_uid)).map_err(one)?;
        }
        let cfg = Self::from_table(root, path, &host_user)?;
        if let Some(dir) = &cfg.own.sockets { open_own_root(dir, owner_uid).map_err(one)?; }
        #[cfg(target_os = "macos")]
        {
            let shared = crate::walls::shared_directories(&cfg);
            if !shared.is_empty() { return Err(shared); }
        }
        Ok(cfg)
    }

    /// Every user the config names, looked up now and kept as a number: on a Mac the gateway asks for no
    /// user once its walls are up (`walls`).
    #[cfg(target_os = "macos")]
    pub fn settle_users(&mut self) -> Result<(), String> {
        for uid in std::iter::once(&mut self.listen.runner_uid).chain(self.host_callers.values_mut().map(|c| &mut c.listen.uid)) {
            *uid = UidSpec::Num(uid.resolve()?);
        }
        Ok(())
    }

    /// [`Config::load_for`]  for a machine that is not the gateway's (`hostside-check --off-host`),
    /// for a file with no `conf_dir` (its menu is then whole): the file is read as it is, nobody's
    /// owner or mode is judged, and `user` looks a name up (the host's users are not asked). Every
    /// rule inside the file is the same. A file with a `conf_dir` is not for this: its menu is the
    /// fragments' too, and the caller does not load it.
    pub fn load_off_host(path: &Path, user: &dyn Fn(&str) -> Result<u32, String>) -> Result<Config, Vec<String>> {
        let text = std::fs::read_to_string(path).map_err(|e| vec![format!("{}: {}", path.display(), access_error(&e))])?;
        let root: toml::Table = text.parse().map_err(|e| vec![format!("{}: {e}", path.display())])?;
        Self::from_table(root, path, user)
    }

    /// [`Config::load_off_host`] with the fragments read from `dir` in place of the directory
    /// the file's own `conf_dir` names (`hostside-check --off-host --gateway-conf-dir`): the
    /// fragments are chosen and folded in as on the host, but nobody's owner or mode is judged,
    /// and a `dir` that cannot be read is an error. The caller says whether the file names a
    /// `conf_dir` at all.
    ///
    /// `listed` is set once `dir` could be listed, whatever a fragment in it then does.
    pub fn load_off_host_with_fragments(path: &Path, dir: &Path, listed: &mut bool, user: &dyn Fn(&str) -> Result<u32, String>) -> Result<Config, Vec<String>> {
        let text = std::fs::read_to_string(path).map_err(|e| vec![format!("{}: {}", path.display(), access_error(&e))])?;
        let mut root: toml::Table = text.parse().map_err(|e| vec![format!("{}: {e}", path.display())])?;
        fold_fragments(&mut root, dir, listed, &read_unowned).map_err(|e| vec![e])?;
        Self::from_table(root, path, user)
    }

    pub fn parse(text: &str) -> Result<Config, Vec<String>> {
        let root: toml::Table = text.parse().map_err(|e| vec![format!("{e}")])?;
        Self::from_table(root, Path::new(""), &host_user)
    }

    /// What is said of a host caller's `limits` that is not a table (HS-120's recheck).
    const NOT_A_TABLE: &str = "a table, as TOML writes one: an array is not taken, its items would be read as the keys in order";

    /// The tables of a config read whole: the old name refused first, then the struct,
    /// then the rules. `file` names the config in what is said of it (nothing, for one
    /// read from text).
    fn from_table(root: toml::Table, file: &Path, user: &dyn Fn(&str) -> Result<u32, String>) -> Result<Config, Vec<String>> {
        let at = |e: String| if file.as_os_str().is_empty() { e } else { format!("{}: {e}", file.display()) };
        // Said by name: the struct would only call it unknown.
        if root.contains_key("agents") {
            return Err(vec![at("`agents` is now `host_callers`, and the old name is not read: rename it".into())]);
        }
        if let Some(own) = root.get("own").and_then(toml::Value::as_table) {
            if let Some(value) = own.get("ceiling") {
                let table = value.as_table().ok_or_else(|| vec![at("own.ceiling: expected a table".into())])?;
                for (key, value) in table {
                    let max = match key.as_str() {
                        "per_minute" => i64::MAX, "concurrent" => 64,
                        "body_max_bytes" => BODY_CEILING as i64, "response_max_bytes" => RESPONSE_CEILING as i64,
                        "max_secs" => MAX_SECS,
                        _ => return Err(vec![at(format!("own.ceiling.{key}: unknown key"))]),
                    };
                    if !value.as_integer().is_some_and(|n| (1..=max).contains(&n)) {
                        return Err(vec![at(format!("own.ceiling.{key}: expected a whole number from 1 to {max}"))]);
                    }
                }
            }
        }
        if let Some(capabilities) = root.get("capabilities").and_then(toml::Value::as_table) {
            for (name, value) in capabilities {
                let max_secs = value
                    .get("ceiling")
                    .and_then(toml::Value::as_table)
                    .and_then(|ceiling| ceiling.get("max_secs"));
                if max_secs.is_some_and(|value| value.as_integer().is_none()) {
                    return Err(vec![at(format!(
                        "capabilities.{name:?}.ceiling.max_secs: expected a whole number from 1 to {MAX_SECS}"
                    ))]);
                }
            }
        }
        // A host caller's grant limits, as TOML wrote them (the ceiling rule's
        // neighbour; HS-120's review and recheck): a table, and in it a whole
        // number. The struct below sees only the JSON: a float that is not
        // finite (`nan`, `inf`) or a datetime is `null` there, a limit left out;
        // an array's items are read as the keys in order, and `[nan, 1, 1, 1,
        // 1]` as a `per_day` left out. Either way the ceiling's number applied
        // in place of what was written, so both are refused here, where the
        // value is still itself. (What the runner registers is the runner's to
        // send: the reading of it is not this ticket's, and is as it was.)
        if let Some(callers) = root.get("host_callers").and_then(toml::Value::as_table) {
            for (name, caller) in callers {
                let Some(grants) = caller.get("grants").and_then(toml::Value::as_table) else {
                    continue;
                };
                for (cap, grant) in grants {
                    let Some(limits) = grant.get("limits") else {
                        continue;
                    };
                    let Some(limits) = limits.as_table() else {
                        return Err(vec![at(format!("host_callers.{name}.grants.{cap:?}.limits: {}", Self::NOT_A_TABLE))]);
                    };
                    if let Some((key, _)) = limits.iter().find(|(_, v)| !v.is_integer()) {
                        return Err(vec![at(format!(
                            "host_callers.{name}.grants.{cap:?}.limits.{key}: a limit is a whole number, as TOML writes one (a float, nan and inf among them, or a datetime, is not: as JSON it would be a limit left out)"
                        ))]);
                    }
                }
            }
        }
        let mut cfg: Config = toml::Value::Table(root).try_into().map_err(|e| vec![at(e.to_string())])?;
        cfg.check_with(user)?;
        cfg.warnings
            .extend(cfg.check_warnings().into_iter().map(at));
        Ok(cfg)
    }

    /// What is allowed but not as an operator may mean it, said at the check and the
    /// start and never refused. A `body_require` key with no `body_values` entry
    /// passes any value, an empty one included.
    pub fn check_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (name, cap) in &self.capabilities {
            if let Capability::HttpRoute {
                body_require: Some(require),
                body_values,
                ..
            } = cap
            {
                for key in require.iter().filter(|k| !body_values.contains_key(*k)) {
                    out.push(format!("capabilities.{name:?}.body_require: {key:?} has no body_values entry, so any value passes, an empty one included; add body_values.{key} to say which values it may have"));
                }
            }
        }
        out
    }

    /// The `http_route` capabilities that can open a GitHub pull request
    /// (POST, a template ending `/pulls`, on a `github_app` upstream) with no
    /// `github_pull_head_key`: a caller may open one from any branch of the
    /// repository. Allowed, as an operator's choice, but said at the check and
    /// the start.
    pub fn pulls_without_head_key(&self) -> Vec<&str> {
        self.capabilities
            .iter()
            .filter(|(_, c)| match c {
                Capability::HttpRoute { upstream, methods, path_template, github_pull_head_key: None, .. } => {
                    // The matcher a call uses: does the template admit POST /repos/x/y/pulls?
                    methods.iter().any(|m| m.eq_ignore_ascii_case("POST"))
                        && Template::parse(path_template).is_ok_and(|t| t.matches("/repos/x/y/pulls").is_some())
                        && matches!(self.upstreams.get(upstream), Some(Upstream::GithubApp { .. }))
                }
                _ => false,
            })
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// One line per capability for `--check-config`: the ceiling in force, and which of
    /// its keys came from the kind's default.
    pub fn ceiling_report(&self) -> Vec<String> {
        self.capabilities.iter().map(|(name, cap)| cap.ceiling_report(&format!("capabilities.{name:?}"))).collect()
    }

    /// Every rule at once, so one run of `--check-config` shows them all.
    pub fn check(&self) -> Result<(), Vec<String>> {
        self.check_with(&host_user)
    }

    /// [`Config::check`] with the user lookup given: one that needs no host numbers a name by
    /// the name, so two names stay two users (`hostside-check --off-host`).
    pub fn check_with(&self, user: &dyn Fn(&str) -> Result<u32, String>) -> Result<(), Vec<String>> {
        let mut bad: Vec<String> = Vec::new();
        if !self.db_path.is_absolute() {
            bad.push("db_path: not an absolute path".into());
        }
        if let Some(addr) = self.metrics_listen {
            if !addr.ip().is_loopback() {
                bad.push("metrics_listen: loopback only".into());
            }
        }
        if self.audit.retention_days == 0 {
            bad.push("audit.retention_days: at least 1".into());
        }
        if let Err(e) = self.listen.runner_uid.resolve_with(user) {
            bad.push(format!("listen.runner_uid: {e}"));
        }
        let mut paths: BTreeSet<&Path> = BTreeSet::new();
        let mut listeners: Vec<(String, &Path)> = vec![
            ("listen.front_sock".into(), &self.listen.front_sock),
            ("listen.register_sock".into(), &self.listen.register_sock),
        ];
        for (name, a) in &self.host_callers {
            listeners.push((format!("host_callers.{name}.listen.path"), &a.listen.path));
        }
        for (what, p) in &listeners {
            if !p.is_absolute() {
                bad.push(format!("{what}: not an absolute path"));
            }
            if !paths.insert(p) {
                bad.push(format!("{what}: {} is another listener's path", p.display()));
            }
        }
        if let Some(dir) = &self.own.sockets {
            if !dir.is_absolute() {
                bad.push("own.sockets: not an absolute path".into());
            }
            if listeners.iter().any(|(_, p)| p.starts_with(dir) || dir.starts_with(p)) {
                bad.push("own.sockets: overlaps a gateway listener's path or directory".into());
            }
        }
        for (name, up) in &self.upstreams {
            bad.extend(check_upstream(name, up, &paths).into_iter().map(|f| f.message));
        }
        for (name, cap) in &self.capabilities {
            bad.extend(check_capability(&self.upstreams, name, cap).into_iter().map(|f| f.message));
        }
        let mut uids: BTreeMap<u32, &str> = BTreeMap::new();
        for (name, a) in &self.host_callers {
            if !valid_plain_name(name) {
                bad.push(format!("host_callers.{name}: a name is ^[a-z0-9][a-z0-9_-]{{0,63}}$"));
            }
            match a.listen.uid.resolve_with(user) {
                Err(e) => bad.push(format!("host_callers.{name}.listen.uid: {e}")),
                Ok(0) => bad.push(format!("host_callers.{name}.listen.uid: not root")),
                Ok(uid) => {
                    if let Some(other) = uids.insert(uid, name) {
                        bad.push(format!("host_callers.{name}.listen.uid: host caller {other} has it"));
                    }
                }
            }
            for (cap, grant) in &a.grants {
                match self.capabilities.get(cap) {
                    None => bad.push(format!("host_callers.{name}.grants.{cap:?}: not on the menu")),
                    Some(c) => {
                        if let Err(e) = c.judge(grant) {
                            bad.push(format!("host_callers.{name}.grants.{cap:?}: {e}"));
                        }
                    }
                }
            }
        }
        if bad.is_empty() {
            Ok(())
        } else {
            Err(bad)
        }
    }
}

/// One rule a definition broke ([`check_upstream`], [`check_capability`]): the
/// menu's message of it, which may quote the definition (the operator's own
/// text, said by `--check-config`), and a closed word, which never does: what
/// an own part's refusal says to the client that sent it (proposal 0013,
/// `crate::own`).
///
/// The message is read as one, by the menu's load ([`Config::check_with`]),
/// and is in no `Debug` line: [`Fault`]'s `Debug` says the word alone. An own
/// part's message would quote a client's definition (`H-60`), and an own part
/// takes the word (`crate::own`), never the message.
#[derive(Clone, PartialEq, Eq)]
pub struct Fault {
    pub message: String,
    pub word: &'static str,
}

impl fmt::Debug for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fault({})", self.word)
    }
}

impl Fault {
    /// A fault of the definition's form: said as the menu says it, and
    /// [`own::BAD_DEFINITION`] to a client.
    fn menu(message: String) -> Fault {
        Fault { message, word: own::BAD_DEFINITION }
    }

    fn with(message: String, word: &'static str) -> Fault {
        Fault { message, word }
    }
}

/// Every rule one upstream of the menu is held to: the ones an own part's is held
/// to too, by the one function both go through ([`check_http_upstream`];
/// [`check_capability`] for a capability), and the menu's alone. `listeners` are
/// the gateway's own sockets, which a tool's may not be.
pub(crate) fn check_upstream(name: &str, up: &Upstream, listeners: &BTreeSet<&Path>) -> Vec<Fault> {
    let mut bad = Vec::new();
    let at = format!("upstreams.{name}");
    match up {
        Upstream::Unix { socket, timeout_secs } => {
            check_upstream_name(&mut bad, name);
            if !socket.is_absolute() {
                bad.push(Fault::menu(format!("upstreams.{name}.socket: not an absolute path")));
            }
            if listeners.contains(socket.as_path()) {
                bad.push(Fault::menu(format!("upstreams.{name}.socket: one of the gateway's own listeners")));
            }
            if !(1..=300).contains(timeout_secs) {
                bad.push(Fault::menu(format!("upstreams.{name}.timeout_secs: 1 to 300")));
            }
        }
        Upstream::Http { base, auth, timeout_secs, allow_private, ca_file, user_agent } => {
            // The rules of an `http` upstream, where the menu and an own part's go through one
            // function: a rule added there cannot miss either.
            check_http_upstream(
                &mut bad,
                name,
                &at,
                HttpUpstream {
                    base,
                    timeout_secs: *timeout_secs,
                    allow_private: *allow_private,
                    credential_header: auth.as_ref().and_then(Auth::header),
                    credential_file: auth.as_ref().map(Auth::file),
                },
            );
            if let Some(agent) = user_agent {
                check_user_agent(&mut bad, &format!("{at}.user_agent"), agent);
            }
            // The menu's alone: an own upstream may not name roots at all (`own::NOT_ALLOWED`).
            if ca_file.as_ref().is_some_and(|p| !p.is_absolute()) {
                bad.push(Fault::menu(format!("{at}.ca_file: not an absolute path")));
            }
        }
        Upstream::GithubApp { app_id, installations, private_key_file, api_base, git_base, allow_private, ca_file, timeout_secs } => {
            check_github_app_upstream(&mut bad, name, GithubAppUpstream {
                app_id: *app_id, installations, api_base, git_base, timeout_secs: *timeout_secs,
                allow_private: *allow_private, private_key_file: Some(private_key_file), ca_file: ca_file.as_deref(),
            });
        }
    }
    bad
}

/// The App fields shared by menu and own upstreams. File checks belong to the menu alone.
pub(crate) struct GithubAppUpstream<'a> {
    pub app_id: u64,
    pub installations: &'a BTreeMap<String, u64>,
    pub api_base: &'a str,
    pub git_base: &'a str,
    pub timeout_secs: u64,
    pub allow_private: bool,
    pub private_key_file: Option<&'a Path>,
    pub ca_file: Option<&'a Path>,
}

pub(crate) fn check_github_app_upstream(bad: &mut Vec<Fault>, name: &str, app: GithubAppUpstream<'_>) {
    check_upstream_name(bad, name);
    if app.app_id == 0 {
        bad.push(Fault::menu(format!("upstreams.{name}.app_id: the App's id")));
    }
    if app.installations.is_empty() {
        bad.push(Fault::menu(format!("upstreams.{name}.installations: at least one owner = installation id")));
    }
    let mut ids = std::collections::BTreeSet::new();
    for id in app.installations.values() {
        if !ids.insert(*id) {
            bad.push(Fault::menu(format!("upstreams.{name}.installations: installation {id} is named for two owners; an installation is one owner's")));
        }
    }
    for (owner, id) in app.installations {
        if scope::owner_name(owner).as_deref() != Some(owner.as_str()) {
            bad.push(Fault::menu(format!("upstreams.{name}.installations: {owner:?} is not a lowercase owner name")));
        }
        if *id == 0 {
            bad.push(Fault::menu(format!("upstreams.{name}.installations.{owner}: the installation's id")));
        }
    }
    if app.private_key_file.is_some_and(|p| !p.is_absolute()) {
        bad.push(Fault::menu(format!("upstreams.{name}.private_key_file: not an absolute path")));
    }
    check_base(bad, &format!("upstreams.{name}.api_base"), app.api_base, app.allow_private);
    check_base(bad, &format!("upstreams.{name}.git_base"), app.git_base, app.allow_private);
    if app.ca_file.is_some_and(|p| !p.is_absolute()) {
        bad.push(Fault::menu(format!("upstreams.{name}.ca_file: not an absolute path")));
    }
    if !(1..=300).contains(&app.timeout_secs) {
        bad.push(Fault::menu(format!("upstreams.{name}.timeout_secs: 1 to 300")));
    }
}

/// Only what capability validation needs from an upstream.
#[derive(Clone, Copy)]
pub(crate) enum CapabilityUpstream<'a> {
    Unix,
    Http(Option<&'a str>),
    GithubApp(&'a BTreeMap<String, u64>),
}

/// Every rule one capability is held to against the upstreams it may name: a
/// menu's, and an own part's, whose menu is its own upstreams alone ([`own`]).
pub(crate) fn check_capability(upstreams: &BTreeMap<String, Upstream>, name: &str, cap: &Capability) -> Vec<Fault> {
    let upstream = upstreams.get(cap.upstream()).map(|up| match up {
        Upstream::Unix { .. } => CapabilityUpstream::Unix,
        Upstream::Http { auth, .. } => CapabilityUpstream::Http(auth.as_ref().and_then(Auth::header)),
        Upstream::GithubApp { installations, .. } => CapabilityUpstream::GithubApp(installations),
    });
    check_capability_on(name, cap, upstream)
}

pub(crate) fn check_capability_on(name: &str, cap: &Capability, upstream: Option<CapabilityUpstream<'_>>) -> Vec<Fault> {
    let mut bad = Vec::new();
    let at = format!("capabilities.{name:?}");
    if !valid_cap_name(name) {
        bad.push(Fault::menu(format!("{at}: a name is ^[a-z0-9][a-z0-9._-]{{0,63}}$")));
    }
    if upstream.is_none() {
        bad.push(Fault::with(format!("{at}.upstream: no upstream {:?}", cap.upstream()), own::UPSTREAM));
    }
    if let Some(d) = cap.description() {
        if d.len() > DESCRIPTION_MAX || d.chars().any(|c| c.is_control()) {
            bad.push(Fault::menu(format!("{at}.description: at most {DESCRIPTION_MAX} bytes, no control characters")));
        }
    }
    let c = cap.ceiling();
    if c.per_day == 0 {
        bad.push(Fault::menu(format!("{at}.ceiling.per_day: at least 1")));
    }
    if c.per_minute == Some(0) {
        bad.push(Fault::menu(format!("{at}.ceiling.per_minute: at least 1, or leave it out")));
    }
    if c.concurrent == 0 {
        bad.push(Fault::menu(format!("{at}.ceiling.concurrent: at least 1")));
    }
    if c.body_max_bytes == 0 || c.body_max_bytes > BODY_CEILING {
        bad.push(Fault::menu(format!("{at}.ceiling.body_max_bytes: 1 to {BODY_CEILING}")));
    }
    if c.response_max_bytes == 0 || c.response_max_bytes > RESPONSE_CEILING {
        bad.push(Fault::menu(format!("{at}.ceiling.response_max_bytes: 1 to {RESPONSE_CEILING}")));
    }
    if cap.ceiling_spec().max_secs.is_some_and(|n| !(1..=MAX_SECS).contains(&n)) {
        bad.push(Fault::menu(format!("{at}.ceiling.max_secs: 1 to {MAX_SECS}")));
    }
    match cap {
        Capability::HttpApi { methods, allow_prefixes, allow_query, allow_query_keys, allow_headers, .. } => {
            match upstream {
                Some(CapabilityUpstream::Http(header)) => check_header_not_credential(&mut bad, &at, allow_headers, header),
                Some(CapabilityUpstream::GithubApp(_)) => bad.push(Fault::with(format!("{at}.upstream: an http_api's upstream is of kind \"http\": the gateway mints a github_app's token itself, for one repository at a time, so it is reached by an http_route"), own::KIND)),
                Some(CapabilityUpstream::Unix) => bad.push(Fault::with(format!("{at}.upstream: an http_api's upstream is of kind \"http\": a tool on this host is a backend"), own::KIND)),
                None => {}
            }
            check_methods(&mut bad, &at, methods);
            check_prefixes_and_query(&mut bad, &at, allow_prefixes, *allow_query, allow_query_keys);
            check_allow_headers(&mut bad, &at, allow_headers);
        }
        Capability::Backend { methods, allow_prefixes, allow_query, allow_query_keys, .. } => {
            // A tool is believed because its socket admits the gateway's uid alone
            // (`A-16`). Nothing reached over TCP can check that, so a tool is a
            // Unix socket and nothing else.
            if upstream.is_some_and(|u| !matches!(u, CapabilityUpstream::Unix)) {
                bad.push(Fault::with(format!("{at}.upstream: a backend's upstream is of kind \"unix\""), own::KIND));
            }
            check_methods(&mut bad, &at, methods);
            check_prefixes_and_query(&mut bad, &at, allow_prefixes, *allow_query, allow_query_keys);
        }
        Capability::HttpRoute {
            methods,
            path_template,
            github_owner_placeholder,
            github_repo_placeholder,
            permissions,
            allow_headers,
            allow_query_keys,
            repos,
            github_pull_head_prefix,
            github_pull_placeholder,
            github_pull_head_key,
            body_keys,
            no_mentions,
            body_values,
            body_require,
            ..
        } => {
            check_methods(&mut bad, &at, methods);
            check_query_keys(&mut bad, &at, allow_query_keys);
            // A key the body rules judge must not come in the query too: the query could carry another value.
            if let Some(keys) = body_keys {
                for k in allow_query_keys.iter().filter(|k| keys.contains(k)) {
                    bad.push(Fault::menu(format!("{at}: {k:?} is in both allow_query_keys and body_keys: the body rules would judge one value while the query could carry another")));
                }
            }
            check_body_rules(&mut bad, &at, methods, body_keys.as_deref(), no_mentions.as_deref(), body_values, body_require.as_deref(), github_pull_head_key.as_deref());
            let names = match Template::parse(path_template) {
                Ok(t) => t.placeholders(),
                Err(e) => {
                    bad.push(Fault::menu(format!("{at}.path_template: {e}")));
                    Vec::new()
                }
            };
            check_allow_headers(&mut bad, &at, allow_headers);
            for (key, value) in [("github_owner_placeholder", github_owner_placeholder), ("github_repo_placeholder", github_repo_placeholder)] {
                if value.as_ref().is_some_and(|v| !names.contains(v)) {
                    bad.push(Fault::with(format!("{at}.{key}: not a placeholder of the template"), own::NOT_ALLOWED));
                }
            }
            match upstream {
                Some(CapabilityUpstream::GithubApp(installations)) => {
                    if github_owner_placeholder.is_none() || github_repo_placeholder.is_none() {
                        bad.push(Fault::menu(format!("{at}: on a github_app upstream, github_owner_placeholder and github_repo_placeholder say which repository a token is for")));
                    }
                    check_permissions(&mut bad, &at, permissions, None);
                    // A route never writes contents: code reaches a repository through
                    // git_push and its judge alone (owner's decision, 2026-12-02). With
                    // contents = "write" a route's token could move or delete any ref
                    // through the REST API, past every rule a push is held to (H-18).
                    if permissions.get("contents").map(String::as_str) == Some("write") {
                        bad.push(Fault::menu(format!("{at}.permissions.contents: \"read\" on an http_route; a change to a repository's contents is a git_push's")));
                    }
                    check_repos(&mut bad, &at, repos, installations);
                    if github_pull_head_prefix.is_none() && (github_pull_placeholder.is_some() || github_pull_head_key.is_some()) {
                        bad.push(Fault::menu(format!("{at}: github_pull_placeholder and github_pull_head_key need github_pull_head_prefix, the head branches that make a pull request the caller's")));
                    }
                    if let Some(prefix) = github_pull_head_prefix {
                        if github_pull_placeholder.is_none() && github_pull_head_key.is_none() {
                            bad.push(Fault::menu(format!("{at}.github_pull_head_prefix: it holds nothing alone; give github_pull_placeholder (the pull request a call names) or github_pull_head_key (the head of a new one)")));
                        }
                        if !scope::valid_ref_prefix(prefix) {
                            bad.push(Fault::menu(format!("{at}.github_pull_head_prefix: what may follow refs/heads/, e.g. \"bot/\"")));
                        }
                        // A grant narrows the prefix by `branch_prefix` in its scope, where a
                        // placeholder's list of values would go.
                        if names.iter().any(|n| n == "branch_prefix") {
                            bad.push(Fault::menu(format!("{at}.path_template: {{branch_prefix}}: with github_pull_head_prefix that name is the scope's own key")));
                        }
                    }
                    if let Some(placeholder) = github_pull_placeholder {
                        // Only where the number is a pull request's. On
                        // .../issues/comments/{n} the gateway would ask about pull request n
                        // and the call would act on comment n: a rule that holds nothing.
                        let named = match (Template::parse(path_template), github_owner_placeholder, github_repo_placeholder) {
                            (Ok(t), Some(owner), Some(repo)) => t.names_pull(owner, repo, placeholder),
                            _ => false,
                        };
                        if !named {
                            bad.push(Fault::menu(format!(
                                "{at}.github_pull_placeholder: only where the template begins /repos/{{owner}}/{{repo}}/pulls/{{{placeholder}}} or /repos/{{owner}}/{{repo}}/issues/{{{placeholder}}}, by the github_owner_placeholder and github_repo_placeholder: anywhere else the number is not a pull request's"
                            )));
                        }
                        // Whose pull request it is is asked of GitHub with this
                        // capability's own token: one that cannot read a pull request
                        // could never be told, and every call would be refused.
                        if !permissions.contains_key("pull_requests") {
                            bad.push(Fault::menu(format!("{at}.permissions: the ownership rule reads the pull request with this capability's token, which needs pull_requests (\"read\" or \"write\")")));
                        }
                        // One counted call is up to eight requests to GitHub (the question
                        // and the call, each at most four: twice more while its token is new
                        // and once more with a fresh one after a 401 to an older one,
                        // `plan::send`), against a quota every client of the
                        // installation shares. Without a minute's limit a day's count could
                        // be spent on it in one burst. It is judged on the ceiling in force
                        // (`c`): given, or the kind's default, it has one, but for a
                        // ceiling written whole as before 2026-12-06, without `per_minute`.
                        if c.per_minute.is_none() {
                            bad.push(Fault::menu(format!("{at}.ceiling.per_minute: required with github_pull_placeholder: each call may cost GitHub up to eight requests, and a day's count must not be spendable in one burst")));
                        }
                    }
                }
                Some(CapabilityUpstream::Http(header)) => {
                    if github_owner_placeholder.is_some() || github_repo_placeholder.is_some() || !permissions.is_empty() || repos.is_some() {
                        bad.push(Fault::with(format!("{at}: github_*_placeholder, permissions and repos belong to a github_app upstream"), own::NOT_ALLOWED));
                    }
                    if github_pull_head_prefix.is_some() || github_pull_placeholder.is_some() || github_pull_head_key.is_some() {
                        bad.push(Fault::with(format!("{at}: github_pull_head_prefix, github_pull_placeholder and github_pull_head_key belong to a github_app upstream"), own::NOT_ALLOWED));
                    }
                    // The gateway's value would win at the send, so this is safe; it is
                    // also a menu that says a caller may set the credential's own header.
                    check_header_not_credential(&mut bad, &at, allow_headers, header);
                }
                Some(CapabilityUpstream::Unix) => bad.push(Fault::with(format!("{at}.upstream: an http_route's upstream is of kind \"http\" or \"github_app\""), own::KIND)),
                None => {}
            }
        }
        Capability::GitPush { permissions, repos, .. } => {
            match upstream {
                Some(CapabilityUpstream::GithubApp(installations)) => {
                    check_permissions(&mut bad, &at, permissions, Some("write"));
                    check_repos(&mut bad, &at, repos, installations);
                }
                Some(_) => bad.push(Fault::with(format!("{at}.upstream: a git_push's upstream is of kind \"github_app\""), own::KIND)),
                None => {}
            }
            check_push_policy(&mut bad, &at, cap);
        }
        Capability::GitFetch { permissions, repos, .. } => match upstream {
            Some(CapabilityUpstream::GithubApp(installations)) => {
                check_permissions(&mut bad, &at, permissions, Some("read"));
                check_repos(&mut bad, &at, repos, installations);
            }
            Some(_) => bad.push(Fault::with(format!("{at}.upstream: a git_fetch's upstream is of kind \"github_app\""), own::KIND)),
            None => {}
        },
    }
    bad
}

/// The same push policy validation is used for every git capability.
fn check_push_policy(bad: &mut Vec<Fault>, at: &str, cap: &Capability) {
    let Capability::GitPush { branch_prefix, tag_prefix, allow_tags, allow_delete, allow_update_existing, protected_refs, .. } = cap else { return };
    // A push says which branches it may write. Without a prefix a guest
    // could write every branch but the protected ones, and only `main`
    // and `master` are protected unless the menu names more: a release
    // branch, `gh-pages` or a default branch of another name would be
    // open (owner's decision, 2026-12-02).
    if branch_prefix.is_none() {
        bad.push(Fault::menu(format!("{at}.branch_prefix: required; a push names the branches it may write, e.g. \"bot/\"")));
    }
    for (key, value) in [("branch_prefix", branch_prefix), ("tag_prefix", tag_prefix)] {
        if value.as_ref().is_some_and(|v| !scope::valid_ref_prefix(v)) {
            bad.push(Fault::menu(format!("{at}.{key}: what may follow refs/heads/ or refs/tags/, e.g. \"bot/\"")));
        }
    }
    if tag_prefix.is_some() && !allow_tags {
        bad.push(Fault::menu(format!("{at}.tag_prefix: set, and allow_tags is not")));
    }
    // A delete followed by a create moves a ref anywhere: a policy that
    // deletes is a policy that updates, and must say so (owner's decision,
    // 2026-12-02).
    if *allow_delete && !allow_update_existing {
        bad.push(Fault::menu(format!("{at}.allow_delete: a deleted ref can be created again anywhere, so allow_delete needs allow_update_existing = true")));
    }
    for r in protected_refs {
        if !gitpkt::check_ref_format(r) {
            bad.push(Fault::menu(format!("{at}.protected_refs: {r:?} is not a full ref name (refs/heads/…)")));
        }
    }
}

/// An `http` upstream as the rules read one, in the menu and in an own part
/// alike ([`check_http_upstream`]).
pub(crate) struct HttpUpstream<'a> {
    pub base: &'a str,
    pub timeout_secs: u64,
    pub allow_private: bool,
    /// The header the credential goes in, where one is named: the menu's
    /// `header_file`, an own part's `header`. `None` for a bearer's, whose
    /// header no caller's ever is, and for an upstream with no credential.
    pub credential_header: Option<&'a str>,
    /// The file the credential is read from, where one is: the menu's alone.
    /// An own part's key came in the same request as its upstream, from no
    /// file of the host's (`NG-67`), so it has none to judge.
    pub credential_file: Option<&'a Path>,
}

/// Every rule an `http` upstream is held to that holds an own part's too, in
/// the menu's order: its name, its base (the address rule, at the operator's
/// `allow_private`), its timeout, and its credential's header. The menu's
/// load calls it ([`check_upstream`]) and so does an own part
/// (`own::judge_upstream`), so a rule added here cannot miss one of them.
/// `at` is where the upstream stands in the menu (`upstreams.<name>`): the
/// menu's messages are built on it, and an own part's refusal takes the word
/// alone.
pub(crate) fn check_http_upstream(bad: &mut Vec<Fault>, name: &str, at: &str, up: HttpUpstream<'_>) {
    check_upstream_name(bad, name);
    check_base(bad, &format!("{at}.base"), up.base, up.allow_private);
    if !(1..=300).contains(&up.timeout_secs) {
        bad.push(Fault::menu(format!("{at}.timeout_secs: 1 to 300")));
    }
    if let Some(file) = up.credential_file {
        if !file.is_absolute() {
            bad.push(Fault::menu(format!("{at}.auth.file: not an absolute path")));
        }
    }
    if let Some(header) = up.credential_header {
        if !credential_header_ok(header) {
            bad.push(Fault::menu(format!("{at}.auth.header: {header:?} is not a header a credential goes in")));
        }
    }
}

/// A `user_agent`: not empty, no space at either end, visible ASCII and spaces, at most 256 bytes.
fn check_user_agent(bad: &mut Vec<Fault>, at: &str, agent: &str) {
    if agent.is_empty() {
        bad.push(Fault::menu(format!("{at}: not empty")));
    } else if agent.starts_with(' ') || agent.ends_with(' ') {
        bad.push(Fault::menu(format!("{at}: no space at either end")));
    } else if !agent.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        bad.push(Fault::menu(format!("{at}: visible ASCII and spaces only")));
    } else if agent.len() > 256 {
        bad.push(Fault::menu(format!("{at}: at most 256 bytes")));
    }
}

/// An upstream's name, by the menu's rule for one: the broker's rule for a
/// grant's name without the dot (`^[a-z0-9][a-z0-9_-]{0,63}$`).
fn check_upstream_name(bad: &mut Vec<Fault>, name: &str) {
    if !valid_plain_name(name) {
        bad.push(Fault::menu(format!("upstreams.{name}: a name is ^[a-z0-9][a-z0-9_-]{{0,63}}$")));
    }
}

pub(crate) fn check_base(bad: &mut Vec<Fault>, at: &str, base: &str, allow_private: bool) {
    match Base::parse(base) {
        Err(e) => bad.push(Fault::menu(format!("{at}: {e}"))),
        Ok(b) if !allow_private && (!b.https || b.is_ip_literal()) => {
            bad.push(Fault::with(format!("{at}: https and a name, unless allow_private = true"), own::ADDRESS));
        }
        Ok(_) => {}
    }
}

fn check_methods(bad: &mut Vec<Fault>, at: &str, methods: &[String]) {
    if methods.is_empty() {
        bad.push(Fault::menu(format!("{at}.methods: at least one")));
    }
    for m in methods {
        if !METHODS.contains(&m.as_str()) {
            bad.push(Fault::menu(format!("{at}.methods: {m:?} is not one of {METHODS:?}")));
        }
    }
}

/// A caller's header that may go on: a lowercase token, and not one a caller never sends.
fn check_allow_headers(bad: &mut Vec<Fault>, at: &str, allow_headers: &[String]) {
    for h in allow_headers {
        let token = !h.is_empty() && h.len() <= 64 && h.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !token || never_forwarded(h) {
            bad.push(Fault::menu(format!("{at}.allow_headers: {h:?} is not a lowercase header a caller may send on")));
        }
    }
}

/// The gateway's value would win at the send, so this is safe; it is also a menu
/// that says a caller may set the credential's own header. `credential` is the
/// header the upstream's credential goes in, where the menu names it.
pub(crate) fn check_header_not_credential(bad: &mut Vec<Fault>, at: &str, allow_headers: &[String], credential: Option<&str>) {
    if let Some(header) = credential {
        if allow_headers.iter().any(|h| h.eq_ignore_ascii_case(header)) {
            bad.push(Fault::with(format!("{at}.allow_headers: {header:?} is the header the upstream's credential goes in"), own::NOT_ALLOWED));
        }
    }
}

/// The paths and the query a `backend` or an `http_api` admits.
fn check_prefixes_and_query(bad: &mut Vec<Fault>, at: &str, allow_prefixes: &[String], allow_query: bool, allow_query_keys: &[String]) {
    if allow_prefixes.is_empty() {
        bad.push(Fault::menu(format!("{at}.allow_prefixes: at least one (\"/\" is every path)")));
    }
    for p in allow_prefixes {
        if p != "/" && !path::canonical(p) {
            bad.push(Fault::menu(format!("{at}.allow_prefixes: {p:?} is not \"/\" or a plain path of whole segments")));
        }
    }
    if allow_query && !allow_query_keys.is_empty() {
        bad.push(Fault::menu(format!("{at}: allow_query and allow_query_keys are one or the other")));
    }
    check_query_keys(bad, at, allow_query_keys);
}

fn check_query_keys(bad: &mut Vec<Fault>, at: &str, keys: &[String]) {
    for k in keys {
        if k.is_empty() || k.len() > 64 || !k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
            bad.push(Fault::menu(format!("{at}.allow_query_keys: {k:?} is not [A-Za-z0-9._-]{{1,64}}")));
        }
    }
}

/// A top-level key of a JSON body, as a menu may name one.
fn body_key(k: &str) -> bool {
    (1..=64).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// An `http_route`'s body rules (proposal 0006, `R-23`). `body_keys` is
/// what makes a body one the gateway reads, so every other rule needs it;
/// a rule about a key it does not list is a menu that contradicts itself;
/// and no rule goes with a method that carries no body.
#[allow(clippy::too_many_arguments)]
fn check_body_rules(bad: &mut Vec<Fault>, at: &str, methods: &[String], keys: Option<&[String]>, no_mentions: Option<&[String]>, values: &BTreeMap<String, Vec<String>>, require: Option<&[String]>, head_key: Option<&str>) {
    if keys.is_none() && no_mentions.is_none() && values.is_empty() && require.is_none() && head_key.is_none() {
        return;
    }
    // A GET or a HEAD carries no body (it is refused one), so on a capability
    // that takes either, a rule would refuse every such call or hold nothing.
    if methods.iter().any(|m| m == "GET" || m == "HEAD") {
        bad.push(Fault::menu(format!("{at}: body_keys, no_mentions, body_values, body_require and github_pull_head_key go with methods that carry a body, and GET and HEAD carry none")));
    }
    let Some(keys) = keys else {
        bad.push(Fault::menu(format!("{at}: no_mentions, body_values, body_require and github_pull_head_key need body_keys, the keys a body may have")));
        return;
    };
    let plain = |bad: &mut Vec<Fault>, name: &str, list: &[String]| {
        if list.is_empty() {
            bad.push(Fault::menu(format!("{at}.{name}: at least one key, or leave it out")));
        }
        for (i, k) in list.iter().enumerate() {
            if !body_key(k) {
                bad.push(Fault::menu(format!("{at}.{name}: {k:?} is not [A-Za-z0-9_-]{{1,64}}")));
            }
            if list[..i].contains(k) {
                bad.push(Fault::menu(format!("{at}.{name}: {k:?} is named twice")));
            }
        }
    };
    plain(bad, "body_keys", keys);
    if let Some(list) = no_mentions {
        plain(bad, "no_mentions", list);
        for k in list.iter().filter(|k| !keys.contains(k)) {
            bad.push(Fault::menu(format!("{at}.no_mentions: {k:?} is not one of body_keys")));
        }
    }
    for (k, allowed) in values {
        if !keys.contains(k) {
            bad.push(Fault::menu(format!("{at}.body_values: {k:?} is not one of body_keys")));
        }
        if allowed.is_empty() || allowed.len() > 32 || allowed.iter().any(|v| v.len() > 256) {
            bad.push(Fault::menu(format!("{at}.body_values.{k}: 1 to 32 strings of at most 256 bytes: the values the key may have")));
        }
    }
    if let Some(list) = require {
        plain(bad, "body_require", list);
        for k in list.iter().filter(|k| !keys.contains(k)) {
            bad.push(Fault::menu(format!("{at}.body_require: {k:?} is not one of body_keys")));
        }
    }
    if head_key.is_some_and(|k| !keys.iter().any(|x| x == k)) {
        bad.push(Fault::menu(format!("{at}.github_pull_head_key: not one of body_keys")));
    }
}

/// The allowlist as a refusal shows it.
fn allowed_permissions() -> String {
    PERMISSIONS_ALLOWED.iter().map(|(name, levels)| format!("{name} = {}", levels.join("|"))).collect::<Vec<_>>().join(", ")
}

/// A token's permissions: never empty (an empty map would ask for all the
/// installation has), and each one on the allowlist at a level it allows.
/// `contents`: the level a git kind needs of it.
fn check_permissions(bad: &mut Vec<Fault>, at: &str, permissions: &BTreeMap<String, String>, contents: Option<&str>) {
    if permissions.is_empty() {
        bad.push(Fault::menu(format!("{at}.permissions: at least one (a token is minted with these and no others)")));
    }
    for (key, level) in permissions {
        if key.is_empty() || key.len() > 64 || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            bad.push(Fault::menu(format!("{at}.permissions: {key:?} is not a permission's name")));
        }
        match PERMISSIONS_ALLOWED.iter().find(|(name, _)| *name == key.as_str()) {
            None => bad.push(Fault::menu(format!("{at}.permissions.{key}: not a permission a capability's token may hold (the allowed: {})", allowed_permissions()))),
            Some((_, levels)) if !levels.contains(&level.as_str()) => {
                bad.push(Fault::menu(format!("{at}.permissions.{key}: {} alone", levels.iter().map(|l| format!("{l:?}")).collect::<Vec<_>>().join(" or "))))
            }
            Some(_) => {}
        }
    }
    match contents {
        Some("write") if permissions.get("contents").map(String::as_str) != Some("write") => bad.push(Fault::menu(format!("{at}.permissions: a push needs contents = \"write\""))),
        Some("read") if permissions.get("contents").map(String::as_str) != Some("read") => bad.push(Fault::menu(format!("{at}.permissions: a fetch needs contents = \"read\""))),
        _ => {}
    }
}

fn check_repos(bad: &mut Vec<Fault>, at: &str, repos: &Option<Vec<String>>, installations: &BTreeMap<String, u64>) {
    let Some(list) = repos else { return };
    match RepoSet::parse(list) {
        None => bad.push(Fault::menu(format!("{at}.repos: a non-empty list of \"owner/repo\" or \"owner/*\""))),
        Some(set) => {
            for owner in set.owners() {
                if !installations.contains_key(owner) {
                    bad.push(Fault::menu(format!("{at}.repos: the upstream has no installation for {owner:?}")));
                }
            }
        }
    }
}


/// Where the gateway's unit and `hostside-check` take the config from.
pub const DEFAULT_PATH: &str = "/etc/hostside-gateway/config.toml";
/// Where it was before the rename to hostside: not read, only looked for.
const OLD_DEFAULT_PATH: &str = "/etc/sb-cap/config.toml";

/// What to add to the error for a config that is not there, when `path` is the default
/// and a file is still at the old one: without it an operator who has not moved the file
/// is told only that there is none.
pub fn old_default_note(path: &Path) -> String {
    old_default_note_with(path, |p| p.exists())
}

fn old_default_note_with(path: &Path, exists: impl Fn(&Path) -> bool) -> String {
    if path == Path::new(DEFAULT_PATH) && exists(Path::new(OLD_DEFAULT_PATH)) {
        format!(" ({OLD_DEFAULT_PATH} is there, and is not read: move it to {DEFAULT_PATH})")
    } else {
        String::new()
    }
}

/// Folds the `.toml` files of `dir` into `root`, in the order of their paths: what the gateway
/// does with its `conf_dir`, on the host and in `hostside-check --off-host --gateway-conf-dir`
/// alike. `read` returns a fragment's text, judging its owner or not as the caller does.
fn fold_fragments(root: &mut toml::Table, dir: &Path, listed: &mut bool, read: &dyn Fn(&Path) -> Result<String, String>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {}", dir.display(), access_error(&e)))?;
    *listed = true;
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    files.sort();
    for file in files {
        let text = read(&file)?;
        let part: toml::Table = text.parse().map_err(|e| format!("{}: {e}", file.display()))?;
        merge_fragment(root, part, &file)?;
    }
    Ok(())
}

fn merge_fragment(root: &mut toml::Table, part: toml::Table, file: &Path) -> Result<(), String> {
    for (key, value) in part {
        if key != "upstreams" && key != "capabilities" {
            return Err(format!("{}: a fragment holds [upstreams.*] and [capabilities.*] alone, not {key:?}", file.display()));
        }
        let toml::Value::Table(entries) = value else {
            return Err(format!("{}: {key} is not a table", file.display()));
        };
        let into = root.entry(key.clone()).or_insert_with(|| toml::Value::Table(Default::default()));
        let toml::Value::Table(into) = into else {
            return Err(format!("{key} is not a table"));
        };
        for (name, entry) in entries {
            if into.contains_key(&name) {
                return Err(format!("{}: {key}.{name} is defined already", file.display()));
            }
            into.insert(name, entry);
        }
    }
    Ok(())
}

/// Reads a file of the menu's, judging what is read rather than what a path
/// named a moment before: the file is opened, the opened file's owner and
/// mode are checked, and so is the directory it is really in (a file of
/// root's in a directory someone else may write can be swapped for another).
/// A link is judged as well as what it leads to. The owners are judged by
/// `owner_uid`: the user the files may be, besides root (the gateway's own).
fn read_owned(p: &Path, owner_uid: u32) -> Result<String, String> {
    read_menu_file(p, Some(owner_uid))
}

/// [`read_owned`] with nobody's owner or mode judged (`hostside-check --off-host
/// --gateway-conf-dir`): what is left is the same, a regular file or an error.
fn read_unowned(p: &Path) -> Result<String, String> {
    read_menu_file(p, None)
}

/// `owner_uid`: judge the owner and mode of the link, the file and its directory, as the gateway
/// does; `None`: judge none of them. Either way only a regular file is read, and it is opened
/// without waiting, so a FIFO is refused as it is not a regular file instead of being waited on.
fn read_menu_file(p: &Path, owner_uid: Option<u32>) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", p.display());
    if let Some(owner_uid) = owner_uid {
        let link = std::fs::symlink_metadata(p).map_err(|e| at(&access_error(&e)))?;
        if link.file_type().is_symlink() && link.uid() != 0 && link.uid() != owner_uid {
            return Err(at(&format!("a link owned by uid {}, neither root nor the gateway's own", link.uid())));
        }
    }
    let mut file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(p).map_err(|e| at(&access_error(&e)))?;
    let md = file.metadata().map_err(|e| at(&access_error(&e)))?;
    if !md.is_file() {
        return Err(at(&"not a regular file"));
    }
    if let Some(owner_uid) = owner_uid {
        judge_owner(p, &md, owner_uid)?;
        // Where the opened file really is: its directory is judged too.
        let real = path_of(&file).map_err(|e| at(&access_error(&e)))?;
        if let Some(dir) = real.parent() {
            let dmd = std::fs::metadata(dir).map_err(|e| format!("{}: {}", dir.display(), access_error(&e)))?;
            judge_owner(dir, &dmd, owner_uid)?;
        }
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|e| at(&access_error(&e)))?;
    Ok(text)
}

/// Opens a directory to walk from it and not to read it: that takes only leave to search it.
#[cfg(target_os = "linux")]
pub(crate) const PIN_DIR: libc::c_int = libc::O_PATH;
#[cfg(not(target_os = "linux"))]
pub(crate) const PIN_DIR: libc::c_int = libc::O_SEARCH;

/// The path of the file a descriptor has open, as the kernel has it now.
#[cfg(target_os = "linux")]
pub(crate) fn path_of(file: &std::fs::File) -> std::io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(file)))
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn path_of(file: &std::fs::File) -> std::io::Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let path = rustix::fs::getpath(file)?;
    Ok(PathBuf::from(std::ffi::OsString::from_vec(path.into_bytes())))
}

/// `p` is root's or `owner_uid`'s, and writable by its owner alone.
fn judge_owner(p: &Path, md: &std::fs::Metadata, owner_uid: u32) -> Result<(), String> {
    if md.mode() & 0o022 != 0 {
        return Err(format!("{}: writable by its group or by others (mode {:o})", p.display(), md.mode() & 0o7777));
    }
    if md.uid() != 0 && md.uid() != owner_uid {
        return Err(format!("{}: owned by uid {}, neither root nor the gateway's own", p.display(), md.uid()));
    }
    Ok(())
}

pub(crate) fn open_own_root(p: &Path, owner_uid: u32) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new().read(true)
        .custom_flags(PIN_DIR | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(p).map_err(|e| format!("own.sockets {}: {}", p.display(), access_error(&e)))?;
    let md = file.metadata().map_err(|e| format!("own.sockets {}: {}", p.display(), access_error(&e)))?;
    judge_owner(p, &md, owner_uid)?;
    Ok(file)
}

fn owner_writable_only(p: &Path, owner_uid: u32) -> Result<(), String> {
    // A link is judged as well as what it leads to: whoever may replace the
    // link decides which file is read.
    let link = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {}", p.display(), access_error(&e)))?;
    if link.file_type().is_symlink() && link.uid() != 0 && link.uid() != owner_uid {
        return Err(format!("{}: a link owned by uid {}, neither root nor the gateway's own", p.display(), link.uid()));
    }
    let md = std::fs::metadata(p).map_err(|e| format!("{}: {}", p.display(), access_error(&e)))?;
    judge_owner(p, &md, owner_uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The note is for the default path with a file left at the old one, and no other case:
    /// catches an operator told only "not there", and the note on a path of their own.
    #[test]
    fn a_config_left_at_the_old_default_path_is_said() {
        let old = Path::new(OLD_DEFAULT_PATH);
        let note = old_default_note_with(Path::new(DEFAULT_PATH), |p| p == old);
        assert!(note.contains(OLD_DEFAULT_PATH) && note.contains("is not read") && note.contains(DEFAULT_PATH), "{note}");
        assert_eq!(old_default_note_with(Path::new(DEFAULT_PATH), |_| false), "");
        assert_eq!(old_default_note_with(Path::new("/tmp/x.toml"), |_| true), "");
    }

    #[test]
    fn own_root_rejects_another_owner() {
        let dir = tempfile::tempdir().unwrap();
        let md = std::fs::metadata(dir.path()).unwrap();
        assert_ne!(md.uid(), 0);
        assert!(judge_owner(dir.path(), &md, md.uid() + 1).is_err());
        assert!(judge_owner(dir.path(), &md, md.uid()).is_ok());
    }
    use serde_json::json;

    #[test]
    fn github_app_faults_keep_field_order_even_with_field_names_in_owners() {
        let up: Upstream = serde_json::from_value(json!({
            "kind": "github_app", "app_id": 0,
            "installations": {"bad.api_base:": 0, "bad.timeout_secs:": 0},
            "private_key_file": "relative", "api_base": "bad", "git_base": "bad",
            "ca_file": "relative", "timeout_secs": 0
        })).unwrap();
        let messages: Vec<_> = check_upstream("gh", &up, &BTreeSet::new()).into_iter().map(|f| f.message).collect();
        assert_eq!(messages.len(), 11, "{messages:?}");
        for (message, field) in messages.iter().zip([".app_id:", ".installations:", ".installations:", ".installations.bad.api_base::", ".installations:", ".installations.bad.timeout_secs::", ".private_key_file:", ".api_base:", ".git_base:", ".ca_file:", ".timeout_secs:"]) {
            assert!(message.starts_with(&format!("upstreams.gh{field}")), "{message}");
        }
    }

    const BASE: &str = r#"
db_path = "/var/lib/hostside-gateway/audit.db"
[listen]
front_sock = "/run/hostside-gateway/front.sock"
register_sock = "/run/hostside-gateway/register.sock"
[upstreams.notes]
kind = "unix"
socket = "/run/notes/cap.sock"
[capabilities."notes.read"]
kind = "backend"
upstream = "notes"
methods = ["GET"]
allow_prefixes = ["/read"]
ceiling = { per_day = 100, per_minute = 10, concurrent = 2, body_max_bytes = 1024, response_max_bytes = 65536 }
"#;

    fn problems(extra: &str) -> String {
        // A bare key goes before the first table, or it would be read into the last one.
        let text = if extra.starts_with('[') { format!("{BASE}\n{extra}") } else { format!("{extra}\n{BASE}") };
        Config::parse(&text).err().map(|v| v.join("; ")).unwrap_or_default()
    }

    #[test]
    fn lowered_host_caller_and_sandbox_limits_keep_their_sources() {
        let cfg = Config::parse(BASE).unwrap();
        let cap = &cfg.capabilities["notes.read"];
        let grant = json!({"limits": {"per_minute": 1, "concurrent": 1}});
        assert_eq!(cap.judge(&grant).unwrap().sources.per_minute, LimitSource::Caller);
        let sandbox = cap.judge_for(&grant, false).unwrap();
        assert_eq!(sandbox.sources.per_minute, LimitSource::Sandbox);
        assert_eq!(sandbox.sources.concurrent, LimitSource::Sandbox);
        assert_eq!(sandbox.sources.body, LimitSource::Menu);
    }

    #[test]
    fn own_host_ceiling_is_closed_bounded_and_resolves_per_kind() {
        let defaults = Config::parse(BASE).unwrap().own.ceiling.resolve(CapKind::HttpApi);
        assert_eq!((defaults.per_minute, defaults.concurrent, defaults.body_max_bytes, defaults.response_max_bytes, defaults.max_secs), (None, 64, BODY_CEILING, RESPONSE_CEILING, MAX_SECS as u64));
        for (key, max) in [("per_minute", i64::MAX), ("concurrent", 64), ("body_max_bytes", BODY_CEILING as i64), ("response_max_bytes", RESPONSE_CEILING as i64), ("max_secs", MAX_SECS)] {
            let mut values = vec!["0".to_string(), "-1".to_string()];
            if max < i64::MAX { values.push((max + 1).to_string()); }
            for value in values {
                let result = problems(&format!("[own]\nceiling = {{ {key} = {value} }}"));
                assert!(result.contains(key) && result.contains(&max.to_string()), "{key} {value}: {result}");
            }
        }
        for key in ["per_day", "other"] {
            assert!(problems(&format!("[own]\nceiling = {{ {key} = 1 }}")).contains(key));
        }
        let cfg = Config::parse(&format!("{BASE}\n[own]\nceiling = {{ per_minute = 3, concurrent = 3, body_max_bytes = 1000, response_max_bytes = 2000, max_secs = 100 }}")).unwrap();
        for kind in [CapKind::Backend, CapKind::HttpApi, CapKind::HttpRoute, CapKind::GitFetch, CapKind::GitPush] {
            let (c, sources) = CeilingSpec::default().resolve_own_on(kind, cfg.own.ceiling);
            assert_eq!(sources.per_minute, LimitSource::Host);
            assert_eq!((c.per_minute, c.concurrent, c.body_max_bytes, c.response_max_bytes, c.max_secs), (Some(3), 3, 1000, 2000, 100));
            assert_eq!(cfg.own.ceiling.report(), format!("own.ceiling: per_minute = {}, concurrent = {}, body_max_bytes = {}, response_max_bytes = {}, max_secs = {}", c.per_minute.unwrap(), c.concurrent, c.body_max_bytes, c.response_max_bytes, c.max_secs));
        }
    }

    #[test]
    fn the_base_parses_and_every_unknown_key_is_refused() {
        let cfg = Config::parse(BASE).unwrap();
        assert_eq!(cfg.audit.retention_days, 30);
        assert_eq!(cfg.listen.runner_uid, UidSpec::Num(0));
        for bad in [
            "surprise = 1",
            "[listen2]\nx = 1",
            "[upstreams.b]\nkind = \"unix\"\nsocket = \"/x\"\nextra = 1",
            "[upstreams.b]\nkind = \"ftp\"\nbase = \"https://example.org\"",
            "[upstreams.b]\nkind = \"http\"\nbase = \"https://example.org\"\nproxy = \"http://127.0.0.1:1\"",
            "[capabilities.x]\nkind = \"http_route\"\nupstream = \"notes\"",
            "[capabilities.x]\nkind = \"backend\"\nupstream = \"notes\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/\"]\nwhat = 1\nceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }",
            "[capabilities.x]\nkind = \"backend\"\nupstream = \"notes\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/\"]\nceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1, per_hour = 2 }",
        ] {
            assert!(Config::parse(&format!("{BASE}\n{bad}")).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn the_menus_rules() {
        let cap = |body: &str| {
            format!("[capabilities.\"t.x\"]\nkind = \"backend\"\nupstream = \"notes\"\n{body}")
        };
        let ok_ceiling = "ceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }";
        for (extra, needle) in [
            ("metrics_listen = \"0.0.0.0:9474\"".to_string(), "loopback"),
            (cap(&format!("methods = [\"GET\"]\nallow_prefixes = [\"/a\"]\n{ok_ceiling}")).replace("\"notes\"", "\"nope\""), "no upstream"),
            (cap(&format!("methods = []\nallow_prefixes = [\"/a\"]\n{ok_ceiling}")), "methods: at least one"),
            (cap(&format!("methods = [\"get\"]\nallow_prefixes = [\"/a\"]\n{ok_ceiling}")), "is not one of"),
            (cap(&format!("methods = [\"CONNECT\"]\nallow_prefixes = [\"/a\"]\n{ok_ceiling}")), "is not one of"),
            (cap(&format!("methods = [\"GET\"]\nallow_prefixes = []\n{ok_ceiling}")), "allow_prefixes: at least one"),
            (cap(&format!("methods = [\"GET\"]\nallow_prefixes = [\"/a/\"]\n{ok_ceiling}")), "plain path"),
            (cap(&format!("methods = [\"GET\"]\nallow_prefixes = [\"/a/../b\"]\n{ok_ceiling}")), "plain path"),
            (cap(&format!("methods = [\"GET\"]\nallow_prefixes = [\"a\"]\n{ok_ceiling}")), "plain path"),
            (cap(&format!("methods = [\"GET\"]\nallow_prefixes = [\"/a\"]\nallow_query = true\nallow_query_keys = [\"q\"]\n{ok_ceiling}")), "one or the other"),
            (cap(&format!("methods = [\"GET\"]\nallow_prefixes = [\"/a\"]\nallow_query_keys = [\"q%\"]\n{ok_ceiling}")), "allow_query_keys"),
            (cap("methods = [\"GET\"]\nallow_prefixes = [\"/a\"]\nceiling = { per_day = 0, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }"), "per_day"),
            (cap("methods = [\"GET\"]\nallow_prefixes = [\"/a\"]\nceiling = { per_day = 1, concurrent = 0, body_max_bytes = 1, response_max_bytes = 1 }"), "concurrent"),
            (cap("methods = [\"GET\"]\nallow_prefixes = [\"/a\"]\nceiling = { per_day = 1, concurrent = 1, body_max_bytes = 0, response_max_bytes = 1 }"), "body_max_bytes"),
            (cap("methods = [\"GET\"]\nallow_prefixes = [\"/a\"]\nceiling = { per_day = 1, concurrent = 1, body_max_bytes = 16777217, response_max_bytes = 1 }"), "body_max_bytes"),
            (cap("methods = [\"GET\"]\nallow_prefixes = [\"/a\"]\nceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 0 }"), "response_max_bytes"),
            (cap("methods = [\"GET\"]\nallow_prefixes = [\"/a\"]\nceiling = { per_day = 1, per_minute = 0, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }"), "per_minute"),
            ("[capabilities.\"Bad\"]\nkind = \"backend\"\nupstream = \"notes\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/\"]\nceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }".to_string(), "a name is"),
            ("[upstreams.again]\nkind = \"unix\"\nsocket = \"/run/hostside-gateway/front.sock\"".to_string(), "own listeners"),
            ("[upstreams.slow]\nkind = \"unix\"\nsocket = \"/x\"\ntimeout_secs = 0".to_string(), "timeout_secs"),
            ("[host_callers.a]\nlisten = { path = \"/run/hostside-gateway/front.sock\", uid = 1000 }".to_string(), "another listener"),
            ("[host_callers.a]\nlisten = { path = \"/run/a.sock\", uid = 0 }".to_string(), "not root"),
            ("[host_callers.a]\nlisten = { path = \"/run/a.sock\", uid = 1000 }\n[host_callers.b]\nlisten = { path = \"/run/b.sock\", uid = 1000 }".to_string(), "has it"),
            ("[host_callers.a]\nlisten = { path = \"/run/a.sock\", uid = 1000 }\n[host_callers.a.grants.\"notes.write\"]".to_string(), "not on the menu"),
            ("[host_callers.a]\nlisten = { path = \"/run/a.sock\", uid = 1000 }\n[host_callers.a.grants.\"notes.read\"]\nlimits = { per_day = 101 }".to_string(), "over_ceiling"),
        ] {
            let got = problems(&extra);
            assert!(got.contains(needle), "{extra}\n  wanted {needle:?}, got {got:?}");
        }
        // And one that holds.
        assert_eq!(
            problems("[host_callers.a]\nlisten = { path = \"/run/a.sock\", uid = 1000 }\n[host_callers.a.grants.\"notes.read\"]\nlimits = { per_day = 100 }"),
            ""
        );
    }

    #[test]
    fn own_socket_root_must_be_absolute_and_not_contain_a_listener() {
        for path in ["relative", "/run/hostside-gateway", "/run/hostside-gateway/front.sock"] {
            assert!(problems(&format!("[own]\nsockets = \"{path}\"")).contains("own.sockets"));
        }
        assert_eq!(problems("[own]\nsockets = \"/run/hostside-own\""), "");
    }

    #[test]
    fn a_grant_inherits_narrows_and_never_widens() {
        let c = Ceiling { per_day: 100, per_minute: Some(10), concurrent: 2, body_max_bytes: 1024, response_max_bytes: 4096, max_secs: 600 };
        let g = c.judge(&json!({})).unwrap();
        assert_eq!(g.limits, Effective { per_day: Some(100), per_minute: Some(10), concurrent: 2, body_max_bytes: 1024, response_max_bytes: 4096, max_secs: 600 });
        assert_eq!(g.scope_header, None);
        let g = c.judge(&json!({"scope": {"repos": ["a/b"]}, "limits": {"per_day": 5, "per_minute": 1, "concurrent": 1}})).unwrap();
        assert_eq!((g.limits.per_day, g.limits.per_minute, g.limits.concurrent), (Some(5), Some(1), 1));
        assert_eq!(g.scope_header.as_deref(), Some(r#"{"repos":["a/b"]}"#));
        for (grant, want) in [
            (json!({"limits": {"per_day": 101}}), GrantError::OverCeiling),
            (json!({"limits": {"per_minute": 11}}), GrantError::OverCeiling),
            (json!({"limits": {"concurrent": 3}}), GrantError::OverCeiling),
            (json!({"limits": {"body_max_bytes": 1025}}), GrantError::OverCeiling),
            (json!({"limits": {"response_max_bytes": 4097}}), GrantError::OverCeiling),
            (json!({"limits": {"max_secs": 60}}), GrantError::BadLimits),
            (json!({"limits": {"per_day": 0}}), GrantError::BadLimits),
            (json!({"limits": {"per_minute": 0}}), GrantError::BadLimits),
            (json!({"limits": {"per_week": 1}}), GrantError::BadLimits),
            (json!({"limits": {"per_day": "5"}}), GrantError::BadLimits),
            (json!({"limits": {"per_day": -1}}), GrantError::BadLimits),
            (json!({"scope": []}), GrantError::BadScope),
            (json!({"scope": {}, "extra": 1}), GrantError::BadGrant),
            (json!([]), GrantError::BadGrant),
            (json!({"scope": {"x": "y".repeat(SCOPE_MAX)}}), GrantError::ScopeTooLarge),
        ] {
            assert_eq!(c.judge(&grant).unwrap_err(), want, "{grant}");
        }
        // No per-minute ceiling: a grant may still set one.
        let open = Ceiling { per_minute: None, ..c };
        assert_eq!(open.judge(&json!({})).unwrap().limits.per_minute, None);
        assert_eq!(open.judge(&json!({"limits": {"per_minute": 500}})).unwrap().limits.per_minute, Some(500));
    }

    #[test]
    fn a_scope_travels_as_ascii() {
        let s = ascii_json(&json!({"who": "zoë", "x": "\u{1F600}", "nl": "a\nb", "del": "\u{7f}"}));
        assert!(s.is_ascii() && !s.bytes().any(|b| b < 0x20 || b == 0x7f), "{s}");
        assert_eq!(serde_json::from_str::<Value>(&s).unwrap(), json!({"who": "zoë", "x": "\u{1F600}", "nl": "a\nb", "del": "\u{7f}"}));
    }

    #[test]
    fn fragments_add_and_never_replace() {
        let dir = tempfile::tempdir().unwrap();
        let conf_d = dir.path().join("conf.d");
        std::fs::create_dir(&conf_d).unwrap();
        let main = dir.path().join("config.toml");
        std::fs::write(&main, format!("conf_dir = {:?}\n{BASE}", conf_d.to_str().unwrap())).unwrap();
        std::fs::write(
            conf_d.join("tool.toml"),
            "[upstreams.tool]\nkind = \"unix\"\nsocket = \"/run/tool/cap.sock\"\n[capabilities.\"tool.run\"]\nkind = \"backend\"\nupstream = \"tool\"\nmethods = [\"POST\"]\nallow_prefixes = [\"/\"]\nceiling = { per_day = 5, concurrent = 1, body_max_bytes = 10, response_max_bytes = 10 }\n",
        )
        .unwrap();
        std::fs::write(conf_d.join("ignored.txt"), "not toml").unwrap();
        let cfg = Config::load(&main).unwrap();
        assert!(cfg.capabilities.contains_key("tool.run") && cfg.capabilities.contains_key("notes.read"));

        std::fs::write(conf_d.join("zz.toml"), "[upstreams.notes]\nkind = \"unix\"\nsocket = \"/elsewhere\"\n").unwrap();
        assert!(Config::load(&main).unwrap_err().join(" ").contains("defined already"));
        std::fs::write(conf_d.join("zz.toml"), "[host_callers.x]\nlisten = { path = \"/x\", uid = 5 }\n").unwrap();
        assert!(Config::load(&main).unwrap_err().join(" ").contains("alone"));
        std::fs::remove_file(conf_d.join("zz.toml")).unwrap();

        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(conf_d.join("tool.toml"), std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Config::load(&main).unwrap_err().join(" ").contains("writable by its group"));
    }

    /// The owners are judged by the uid given to `load_for`, not by the one running: a file
    /// of the gateway's user's is taken by a check run as root, as the gateway's own takes it.
    /// A file of another user's cannot be made without root, so as root the file, its `conf_dir`
    /// and a fragment are given to a uid of their own and read as that user's (taken) and as
    /// another's (refused, the owner named); as any other user they stay this test's own, and
    /// are refused when read as another user's, by the same words.
    #[test]
    fn the_owners_are_judged_by_the_uid_given() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let conf_d = dir.path().join("conf.d");
        std::fs::create_dir(&conf_d).unwrap();
        let main = dir.path().join("config.toml");
        std::fs::write(&main, format!("conf_dir = {:?}\n{BASE}", conf_d.to_str().unwrap())).unwrap();
        let frag = conf_d.join("tool.toml");
        std::fs::write(&frag, "[upstreams.tool]\nkind = \"unix\"\nsocket = \"/run/tool/cap.sock\"\n[capabilities.\"tool.run\"]\nkind = \"backend\"\nupstream = \"tool\"\nmethods = [\"POST\"]\nallow_prefixes = [\"/\"]\nceiling = { per_day = 5, concurrent = 1, body_max_bytes = 10, response_max_bytes = 10 }\n").unwrap();
        // Root's work: the file (a directory too) becomes `uid`'s.
        fn give(p: &Path, uid: u32) {
            let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::chown(c.as_ptr(), uid, uid) }, 0, "chown {}: {}", p.display(), std::io::Error::last_os_error());
        }
        let me = unsafe { libc::geteuid() };
        let (gateway, other) = if me == 0 {
            give(&main, 930_000);
            give(&frag, 930_000);
            (930_000, 930_001)
        } else {
            (me, me + 1)
        };
        assert_eq!(std::fs::metadata(&main).unwrap().uid(), gateway);
        assert_eq!(std::fs::metadata(&frag).unwrap().uid(), gateway);
        let of = |p: &Path, uid: u32| format!("{}: owned by uid {uid}, neither root nor the gateway's own", p.display());
        // As the gateway's own user: taken, the fragment too.
        let cfg = Config::load_for(&main, gateway).unwrap();
        assert!(cfg.capabilities.contains_key("tool.run"));
        // As another user: the file is refused by its owner, and nothing else is read.
        assert_eq!(Config::load_for(&main, other).unwrap_err(), vec![of(&main, gateway)]);
        // As the user running (the gateway's `load`): the file is this user's or it is not.
        assert_eq!(Config::load(&main).is_ok(), me == gateway);
        if me == 0 {
            // A fragment, and the directory, of another user's: refused too, each by its owner.
            give(&frag, other);
            assert_eq!(Config::load_for(&main, gateway).unwrap_err(), vec![of(&frag, other)]);
            give(&conf_d, other);
            assert_eq!(Config::load_for(&main, gateway).unwrap_err(), vec![of(&conf_d, other)]);
        }
    }

    /// A GitHub App upstream and one capability of each kind that uses it.
    const APP: &str = r#"
[upstreams.gh]
kind = "github_app"
app_id = 1
installations = { "example-org" = 7 }
private_key_file = "/etc/hostside-gateway/keys/app.pem"
[capabilities."git.push"]
kind = "git_push"
upstream = "gh"
permissions = { contents = "write" }
branch_prefix = "bot/"
allow_update_existing = true
ceiling = { per_day = 10, concurrent = 1, pack_max_bytes = 1048576, response_max_bytes = 65536 }
[capabilities."git.fetch"]
kind = "git_fetch"
upstream = "gh"
permissions = { contents = "read" }
ceiling = { per_day = 10, concurrent = 1, body_max_bytes = 65536, response_max_bytes = 1048576 }
[capabilities."github.pr"]
kind = "http_route"
upstream = "gh"
permissions = { pull_requests = "write" }
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
allow_headers = ["content-type", "accept"]
ceiling = { per_day = 10, concurrent = 1, body_max_bytes = 65536, response_max_bytes = 65536 }
"#;

    fn app_problems(from: &str, to: &str) -> String {
        assert!(APP.contains(from), "{from}");
        Config::parse(&format!("{BASE}\n{}", APP.replacen(from, to, 1))).err().map(|v| v.join("; ")).unwrap_or_default()
    }

    #[test]
    fn the_kinds_that_carry_a_credential_parse() {
        let cfg = Config::parse(&format!("{BASE}\n{APP}")).unwrap();
        let push = &cfg.capabilities["git.push"];
        assert_eq!(push.kind().name(), "git_push");
        assert_eq!(push.ceiling().body_max_bytes, 1 << 20, "pack_max_bytes is body_max_bytes by a push's name");
        let policy = push.push_policy().unwrap();
        assert_eq!(policy.protected_refs, vec!["refs/heads/main", "refs/heads/master"], "protected unless the menu says otherwise");
        assert!(!policy.allow_delete && !policy.allow_tags && policy.allow_update_existing);
    }

    #[test]
    fn an_upstream_on_a_network_is_https_and_a_name_unless_it_says_private() {
        let http = |base: &str, extra: &str| problems(&format!("[upstreams.api]\nkind = \"http\"\nbase = {base:?}\n{extra}"));
        assert_eq!(http("https://api.example.org", ""), "");
        assert_eq!(http("https://api.example.org/v1", "auth = { kind = \"bearer_file\", file = \"/etc/hostside-gateway/keys/t\" }"), "");
        assert!(http("http://api.example.org", "").contains("unless allow_private"));
        assert!(http("https://192.0.2.1", "").contains("unless allow_private"));
        assert_eq!(http("http://127.0.0.1:8080", "allow_private = true"), "");
        assert!(http("ftp://api.example.org", "").contains("upstreams.api.base"));
        assert!(http("https://user@api.example.org", "").contains("upstreams.api.base"));
        assert!(http("https://api.example.org", "auth = { kind = \"bearer_file\", file = \"keys/t\" }").contains("absolute"));
        assert!(http("https://api.example.org", "auth = { kind = \"header_file\", header = \"Host\", file = \"/k\" }").contains("auth.header"));
        assert!(http("https://api.example.org", "auth = { kind = \"header_file\", header = \"x-api-key\", file = \"/k\" }").is_empty());
        let route = "[capabilities.r]\nkind = \"http_route\"\nupstream = \"api\"\nmethods = [\"GET\"]\npath_template = \"/items\"\nallow_headers = [\"x-api-key\"]\nceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }";
        assert!(http("https://api.example.org", &format!("auth = {{ kind = \"header_file\", header = \"X-Api-Key\", file = \"/k\" }}\n{route}")).contains("the header the upstream's credential goes in"));
        assert!(app_problems("private_key_file", "api_base = \"http://api.example.org\"\nprivate_key_file").contains("api_base"));
    }

    #[test]
    fn an_http_upstream_may_name_a_user_agent_of_visible_ascii_and_nothing_else() {
        let http = |agent: &str| problems(&format!("[upstreams.api]\nkind = \"http\"\nbase = \"https://api.example.org\"\nuser_agent = {}\n", toml::Value::String(agent.into())));
        assert_eq!(http("example-bot/1.0 (+https://bot.example.com)"), "");
        assert_eq!(http(&"a".repeat(256)), "");
        for (bad, why) in [("", "not empty"), (" bot", "no space"), ("bot ", "no space"), ("bot\tx", "visible ASCII"), ("bot\nx", "visible ASCII"), ("b\u{f6}t", "visible ASCII"), ("bot\u{7f}", "visible ASCII"), (&"a".repeat(257), "256 bytes")] {
            let text = http(bad);
            assert!(text.contains("upstreams.api.user_agent") && text.contains(why), "{bad:?}: {text}");
        }
        // Only an `http` upstream takes it.
        for kind in ["kind = \"unix\"\nsocket = \"/run/t.sock\"", "kind = \"github_app\"\napp_id = 1\ninstallations = { a = 1 }\nprivate_key_file = \"/k\""] {
            assert!(Config::parse(&format!("{BASE}\n[upstreams.api]\n{kind}\nuser_agent = \"x\"\n")).is_err(), "{kind}");
        }
    }

    #[test]
    fn a_faults_debug_says_its_word_and_never_its_message() {
        // A message quotes the definition, as the operator's own text that `--check-config` says it.
        // An own part's message would quote a client's (proposal 0013, `H-60`), and that path takes
        // the word alone (`crate::own`), so a `Fault` is never formatted for its message.
        let with_header = |header: &str| {
            Upstream::Http {
                base: "https://api.example.org/private-prefix".into(),
                auth: Some(Auth::HeaderFile { header: header.into(), file: "/keys/k".into() }),
                timeout_secs: 60,
                allow_private: false,
                ca_file: None,
                user_agent: None,
            }
        };
        let faults = check_upstream("api", &with_header("x_internal_key!"), &BTreeSet::new());
        assert_eq!(faults.len(), 1, "{faults:?}");
        assert!(faults[0].message.contains("x_internal_key!"), "the menu's message quotes the header");
        assert_eq!(format!("{:?}", faults[0]), "Fault(bad_definition)");
        assert_eq!(format!("{:#?}", faults[0]), "Fault(bad_definition)");
        assert_eq!(format!("{:?}", faults), "[Fault(bad_definition)]");
        assert_eq!(format!("{:#?}", faults), "[\n    Fault(bad_definition),\n]");
        // A fault with a word of its own, and a message that names a capability's upstream.
        let cap: Capability = serde_json::from_value(json!({ "kind": "http_route", "upstream": "nowhere_internal", "methods": ["GET"], "path_template": "/private/{x}" })).unwrap();
        let faults = check_capability(&BTreeMap::new(), "r", &cap);
        assert!(faults[0].message.contains("nowhere_internal"), "{}", faults[0].message);
        assert_eq!(format!("{:?}", faults[0]), "Fault(upstream)");
    }

    #[test]
    fn a_token_is_never_wider_than_a_capability_needs() {
        assert!(app_problems("installations = { \"example-org\" = 7 }", "installations = {}").contains("at least one owner"));
        assert!(app_problems("installations = { \"example-org\" = 7 }", "installations = { \"Example-Org\" = 7 }").contains("lowercase owner"));
        assert!(app_problems("permissions = { pull_requests = \"write\" }", "permissions = {}").contains("at least one"));
        assert!(app_problems("permissions = { pull_requests = \"write\" }", "").contains("at least one"), "left out is empty, and refused the same");
        // An allowlist: these were each found to pass the old denylist, or never could.
        for never in [
            "workflows", "administration", "secrets", "organization_secrets", "dependabot_secrets", "members",
            "organization_self_hosted_runners", "organization_hooks", "organization_projects",
            "organization_personal_access_tokens", "organization_custom_roles", "organization_user_blocking",
            "repository_hooks", "actions_variables", "environments", "deployments", "secret_scanning_alerts",
            "pages", "packages", "single_file", "made_up",
        ] {
            let p = app_problems("permissions = { pull_requests = \"write\" }", &format!("permissions = {{ {never} = \"read\" }}"));
            assert!(p.contains("not a permission a capability's token may hold"), "{never}: {p}");
        }
        // Allowed names, at levels they do not allow.
        for (name, level) in [("actions", "write"), ("checks", "write"), ("statuses", "write"), ("metadata", "write"), ("pull_requests", "admin")] {
            let p = app_problems("permissions = { pull_requests = \"write\" }", &format!("permissions = {{ {name} = \"{level}\" }}"));
            assert!(p.contains("alone"), "{name} = {level}: {p}");
        }
        assert!(app_problems("permissions = { pull_requests = \"write\" }", "permissions = { pull_requests = \"admin\" }").contains("\"read\" or \"write\""));
        for (name, level) in [("issues", "write"), ("checks", "read"), ("statuses", "read"), ("actions", "read"), ("metadata", "read"), ("contents", "read")] {
            assert_eq!(app_problems("permissions = { pull_requests = \"write\" }", &format!("permissions = {{ {name} = \"{level}\" }}")), "", "{name} = {level}");
        }
        assert!(app_problems("permissions = { contents = \"write\" }", "permissions = { contents = \"read\" }").contains("a push needs contents"));
        assert!(app_problems("permissions = { contents = \"read\" }", "permissions = { metadata = \"read\" }").contains("a fetch needs contents"));
        assert_eq!(app_problems("permissions = { contents = \"read\" }", "permissions = { contents = \"read\" }"), "");
        assert_eq!(app_problems("permissions = { contents = \"read\" }", "permissions = { contents = \"read\", metadata = \"read\" }"), "");
        assert!(app_problems("permissions = { contents = \"read\" }", "permissions = { contents = \"write\" }").contains("a fetch needs contents = \"read\""));
    }

    #[test]
    fn an_installation_is_one_owners() {
        let p = app_problems("installations = { \"example-org\" = 7 }", "installations = { \"example-org\" = 7, \"other-org\" = 7 }");
        assert!(p.contains("named for two owners"), "{p}");
        assert_eq!(app_problems("installations = { \"example-org\" = 7 }", "installations = { \"example-org\" = 7, \"other-org\" = 8 }"), "");
    }

    /// An `http_api` on an `http` upstream, with `extra` keys; the rest of the config is `BASE`.
    fn api_problems(upstream: &str, extra: &str) -> String {
        problems(&format!(
            "[upstreams.api]\nkind = \"http\"\nbase = \"https://api.example.com/v1\"\nauth = {{ kind = \"header_file\", header = \"x-api-key\", file = \"/etc/hostside-gateway/keys/api\" }}\n\
             [capabilities.jira]\nkind = \"http_api\"\nupstream = \"{upstream}\"\n{extra}"
        ))
    }

    #[test]
    fn an_http_api_is_judged_as_a_backends_paths_and_a_routes_headers() {
        let ok = "methods = [\"GET\"]\nallow_prefixes = [\"/\"]\nallow_query = true\n";
        assert_eq!(api_problems("api", ok), "");
        assert_eq!(api_problems("api", &format!("{ok}description = \"Reads.\"\nallow_headers = [\"accept\"]\nceiling = {{ per_day = 5 }}")), "");
        // Its ceiling when it writes none is an http_route's.
        let cfg = Config::parse(&format!(
            "{BASE}\n[upstreams.api]\nkind = \"http\"\nbase = \"https://api.example.com\"\n[capabilities.jira]\nkind = \"http_api\"\nupstream = \"api\"\n{ok}"
        ))
        .unwrap();
        assert_eq!(cfg.capabilities["jira"].kind(), CapKind::HttpApi);
        assert_eq!(cfg.capabilities["jira"].ceiling(), CapKind::HttpRoute.default_ceiling());
        assert_eq!(CapKind::HttpApi.name(), "http_api");

        let wrong = |upstream: &str, extra: &str, needle: &str| {
            let p = api_problems(upstream, extra);
            assert!(p.contains(needle), "{extra:?} on {upstream}: wanted {needle:?}, got {p:?}");
        };
        // The upstream: `http` alone, each other kind with its reason.
        wrong("notes", ok, "an http_api's upstream is of kind \"http\": a tool on this host is a backend");
        wrong("nope", ok, "no upstream");
        let hub = |extra: &str| {
            problems(&format!(
                "[upstreams.gh]\nkind = \"github_app\"\napp_id = 1\ninstallations = {{ \"example-org\" = 7 }}\nprivate_key_file = \"/etc/hostside-gateway/keys/app.pem\"\n[capabilities.j]\nkind = \"http_api\"\nupstream = \"gh\"\n{extra}"
            ))
        };
        let p = hub(ok);
        assert!(p.contains("the gateway mints a github_app's token itself, for one repository at a time, so it is reached by an http_route"), "{p}");
        // What a backend and a route refuse, refused by name.
        wrong("api", "allow_prefixes = [\"/\"]", "methods"); // missing: a parse error naming the key
        wrong("api", "methods = []\nallow_prefixes = [\"/\"]", "methods: at least one");
        wrong("api", "methods = [\"get\"]\nallow_prefixes = [\"/\"]", "is not one of");
        wrong("api", "methods = [\"GET\"]", "allow_prefixes");
        wrong("api", "methods = [\"GET\"]\nallow_prefixes = []", "allow_prefixes: at least one");
        for bad in ["/a/", "a", "/a/../b", "/a//b", "/a%2fb"] {
            wrong("api", &format!("methods = [\"GET\"]\nallow_prefixes = [{bad:?}]"), "plain path");
        }
        wrong("api", &format!("{ok}allow_query_keys = [\"q\"]"), "one or the other");
        wrong("api", "methods = [\"GET\"]\nallow_prefixes = [\"/\"]\nallow_query_keys = [\"q%\"]", "allow_query_keys");
        for h in ["authorization", "cookie", "x-forwarded-for", "Content-Type", "host", "x-http-method-override", "user-agent", "x-capability-client"] {
            wrong("api", &format!("{ok}allow_headers = [{h:?}]"), "allow_headers");
        }
        wrong("api", &format!("{ok}allow_headers = [\"x-api-key\"]"), "is the header the upstream's credential goes in");
        // No body rules, permissions, repos or github keys: unknown keys.
        for key in [
            "body_keys = [\"a\"]",
            "no_mentions = [\"a\"]",
            "body_require = [\"a\"]",
            "permissions = { issues = \"read\" }",
            "repos = [\"example-org/one\"]",
            "path_template = \"/a\"",
            "github_repo_placeholder = \"repo\"",
            "scope = {}",
            "allow_methods = [\"GET\"]",
        ] {
            wrong("api", &format!("{ok}{key}"), "unknown field");
        }
    }

    #[test]
    fn an_http_apis_grant_takes_no_scope_and_limits_as_any_grant() {
        let cfg = Config::parse(&format!(
            "{BASE}\n[upstreams.api]\nkind = \"http\"\nbase = \"https://api.example.com\"\n[capabilities.jira]\nkind = \"http_api\"\nupstream = \"api\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/\"]\nceiling = {{ per_day = 10 }}"
        ))
        .unwrap();
        let cap = &cfg.capabilities["jira"];
        assert_eq!(cap.judge(&json!({})).unwrap().limits.per_day, Some(10));
        assert_eq!(cap.judge(&json!({"scope": {}, "limits": {"per_day": 3}})).unwrap().limits.per_day, Some(3));
        assert_eq!(cap.judge(&json!({"limits": {"per_day": 11}})), Err(GrantError::OverCeiling));
        for scope in [json!({"repos": ["example-org/one"]}), json!({"prefixes": ["/a"]}), json!({"branch_prefix": "bot/"})] {
            assert_eq!(cap.judge(&json!({"scope": scope})), Err(GrantError::BadScope), "{scope}");
        }
    }

    #[test]
    fn a_route_never_writes_contents() {
        let p = app_problems("permissions = { pull_requests = \"write\" }", "permissions = { pull_requests = \"write\", contents = \"write\" }");
        assert!(p.contains("a change to a repository's contents is a git_push's"), "{p}");
        assert_eq!(app_problems("permissions = { pull_requests = \"write\" }", "permissions = { pull_requests = \"write\", contents = \"read\" }"), "");
    }

    #[test]
    fn a_push_that_deletes_must_also_update() {
        let p = app_problems("allow_update_existing = true\n", "allow_delete = true\n");
        assert!(p.contains("allow_delete needs allow_update_existing"), "{p}");
        assert_eq!(app_problems("allow_update_existing = true\n", "allow_update_existing = true\nallow_delete = true\n"), "");
    }

    #[test]
    fn a_push_names_the_branches_it_may_write() {
        let p = app_problems("branch_prefix = \"bot/\"\n", "");
        assert!(p.contains("capabilities.\"git.push\".branch_prefix: required"), "{p}");
        // Protecting more refs is not a prefix: the menu still has to say where a push goes.
        let p = app_problems("branch_prefix = \"bot/\"", "protected_refs = [\"refs/heads/main\", \"refs/heads/release\"]");
        assert!(p.contains("branch_prefix: required"), "{p}");
    }

    #[test]
    fn a_kind_goes_with_its_upstream() {
        assert!(app_problems("kind = \"git_push\"\nupstream = \"gh\"", "kind = \"git_push\"\nupstream = \"notes\"").contains("of kind \"github_app\""));
        assert!(app_problems("kind = \"http_route\"\nupstream = \"gh\"", "kind = \"http_route\"\nupstream = \"notes\"").contains("\"http\" or \"github_app\""));
        let p = problems("[upstreams.api]\nkind = \"http\"\nbase = \"http://127.0.0.1:1\"\nallow_private = true\n[capabilities.t]\nkind = \"backend\"\nupstream = \"api\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/\"]\nceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }");
        assert!(p.contains("a backend's upstream is of kind \"unix\""), "{p}");
        assert!(app_problems("github_owner_placeholder = \"owner\"\n", "").contains("say which repository"));
        assert!(app_problems("github_repo_placeholder = \"repo\"", "github_repo_placeholder = \"project\"").contains("not a placeholder"));
        assert!(app_problems("path_template = \"/repos/{owner}/{repo}/pulls\"", "path_template = \"/repos/{owner}/{repo}/../x\"").contains("path_template"));
        for h in ["authorization", "cookie", "x-forwarded-for", "Content-Type", "capability-client", "host", "x-http-method-override", "x-http-method", "x-method-override", "x-capability-client", "capability.client"] {
            assert!(app_problems("allow_headers = [\"content-type\", \"accept\"]", &format!("allow_headers = [{h:?}]")).contains("allow_headers"), "{h}");
        }
    }

    /// A capability under the ownership rule, on the App's upstream.
    const OWN: &str = r#"
[capabilities."github.pr.comment"]
kind = "http_route"
upstream = "gh"
permissions = { pull_requests = "write" }
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/issues/{number}/comments"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_head_prefix = "bot/"
github_pull_placeholder = "number"
body_keys = ["body"]
no_mentions = ["body"]
ceiling = { per_day = 10, per_minute = 5, concurrent = 1, body_max_bytes = 65536, response_max_bytes = 65536 }
"#;

    /// One that opens pull requests: no number yet, and a head to hold.
    const OPEN: &str = r#"
[capabilities."github.pr.open"]
kind = "http_route"
upstream = "gh"
permissions = { pull_requests = "write", contents = "read" }
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_head_prefix = "bot/"
github_pull_head_key = "head"
body_keys = ["title", "body", "head", "base", "draft"]
ceiling = { per_day = 10, concurrent = 1, body_max_bytes = 65536, response_max_bytes = 65536 }
"#;

    #[test]
    fn pulls_opened_without_a_head_key_are_listed() {
        let cfg = Config::parse(&format!("{BASE}\n{APP}")).unwrap();
        assert_eq!(cfg.pulls_without_head_key(), ["github.pr"]);
        let cfg = Config::parse(&format!("{BASE}\n{APP}\n{OPEN}")).unwrap();
        assert_eq!(cfg.pulls_without_head_key(), ["github.pr"], "the open one holds its head, the other does not");
        let keyed = APP.replace("allow_headers = [\"content-type\", \"accept\"]", "github_pull_head_prefix = \"bot/\"\ngithub_pull_head_key = \"head\"\nbody_keys = [\"title\", \"head\", \"base\"]");
        assert!(Config::parse(&format!("{BASE}\n{keyed}")).unwrap().pulls_without_head_key().is_empty());
    }

    #[test]
    fn what_admits_a_post_to_pulls_is_what_is_warned_of() {
        let with = |from: &str, to: &str| Config::parse(&format!("{BASE}\n{}", APP.replacen(from, to, 1))).unwrap().pulls_without_head_key().len();
        let (tpl, m) = ("path_template = \"/repos/{owner}/{repo}/pulls\"", "methods = [\"POST\"]\npath_template");
        assert_eq!(with(tpl, tpl), 1);
        assert_eq!(with(tpl, "path_template = \"/repos/{owner}/{repo}/{resource}\""), 1, "a placeholder admits pulls");
        assert_eq!(with("methods = [\"POST\"]\npath_template", "methods = [\"GET\", \"POST\", \"PATCH\"]\npath_template"), 1, "POST among several");
        assert_eq!(with(m, "methods = [\"GET\"]\npath_template"), 0, "GET alone");
        assert_eq!(with(tpl, "path_template = \"/repos/{owner}/{repo}/issues\""), 0, "not /pulls");
        // An http upstream is out of scope: the key is for a github_app one.
        let http = "[upstreams.web]\nkind = \"http\"\nbase = \"https://api.example.org\"\n[capabilities.\"web.pr\"]\nkind = \"http_route\"\nupstream = \"web\"\nmethods = [\"POST\"]\npath_template = \"/repos/x/y/pulls\"\n";
        assert!(Config::parse(&format!("{BASE}\n{http}")).unwrap().pulls_without_head_key().is_empty());
    }

    #[test]
    fn a_body_require_key_with_no_body_values_entry_is_warned_of() {
        const ONE: &str = "capabilities.\"github.pr\".body_require: \"title\" has no body_values entry, so any value passes, an empty one included; add body_values.title to say which values it may have";
        // The github.pr route of APP, with body rules added before its allow_headers.
        let menu = |rules: &str| {
            APP.replacen("allow_headers = [\"content-type\", \"accept\"]", &format!("body_keys = [\"title\", \"base\", \"body\"]\n{rules}\nallow_headers = [\"content-type\", \"accept\"]"), 1)
        };
        let with = |rules: &str| {
            Config::parse(&format!("{BASE}\n{}", menu(rules)))
                .unwrap_or_else(|e| panic!("{rules}: {e:?}"))
                .warnings
        };
        // (a) Presence only: it loads, and the one line is said.
        assert_eq!(with("body_require = [\"title\"]"), [ONE]);
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        std::fs::write(
            &file,
            format!("{BASE}\n{}", menu("body_require = [\"title\"]")),
        )
        .unwrap();
        assert_eq!(
            Config::load(&file).unwrap().warnings,
            [format!("{}: {ONE}", file.display())]
        );
        // (b) A value list covers the key: no warning.
        assert!(with("body_require = [\"title\"]\nbody_values = { title = [\"x\"] }").is_empty());
        // (c) Two required keys, one covered: one warning, naming the other.
        let two = with("body_require = [\"title\", \"base\"]\nbody_values = { base = [\"main\"] }");
        assert_eq!(two.len(), 1, "{two:?}");
        assert!(
            two[0].contains("\"title\" has no body_values entry"),
            "{two:?}"
        );
        // No body_require, no warning.
        assert!(with("").is_empty());
    }

    #[test]
    fn a_query_key_is_not_also_a_body_key() {
        // The github.pr route of APP, with body rules and a query allowance added before its allow_headers.
        let with = |rules: &str| {
            let menu = APP.replacen(
                "allow_headers = [\"content-type\", \"accept\"]",
                &format!("{rules}\nallow_headers = [\"content-type\", \"accept\"]"),
                1,
            );
            Config::parse(&format!("{BASE}\n{menu}"))
                .err()
                .map(|v| v.join("; "))
                .unwrap_or_default()
        };
        // Refused with an overlap, and the message names the key.
        let one =
            with("body_keys = [\"title\", \"base\", \"body\"]\nallow_query_keys = [\"title\"]");
        assert!(
            one.contains("\"title\" is in both allow_query_keys and body_keys"),
            "{one}"
        );
        // Each overlapping key is named.
        let two = with("body_keys = [\"title\", \"base\", \"body\"]\nallow_query_keys = [\"title\", \"base\", \"page\"]");
        assert!(
            two.contains("\"title\" is in both")
                && two.contains("\"base\" is in both")
                && !two.contains("\"page\""),
            "{two}"
        );
        // Accepted without one, with or without body_keys.
        assert_eq!(
            with("body_keys = [\"title\", \"body\"]\nallow_query_keys = [\"page\"]"),
            ""
        );
        assert_eq!(
            with("allow_query_keys = [\"title\"]"),
            "",
            "no body_keys: nothing to overlap"
        );
    }

    fn problems_in(menu: &str, from: &str, to: &str) -> String {
        assert!(menu.contains(from), "{from}");
        Config::parse(&format!("{BASE}\n{APP}\n{}", menu.replacen(from, to, 1))).err().map(|v| v.join("; ")).unwrap_or_default()
    }

    fn own_problems(from: &str, to: &str) -> String {
        problems_in(OWN, from, to)
    }

    fn open_problems(from: &str, to: &str) -> String {
        problems_in(OPEN, from, to)
    }

    #[test]
    fn the_ownership_rule_has_a_prefix_and_a_number_that_is_a_pull_requests() {
        assert_eq!(own_problems("methods", "methods"), "");
        assert_eq!(open_problems("methods", "methods"), "");
        let cfg = Config::parse(&format!("{BASE}\n{APP}\n{OWN}\n{OPEN}")).unwrap();
        let (comment, open) = (&cfg.capabilities["github.pr.comment"], &cfg.capabilities["github.pr.open"]);
        assert_eq!((comment.head_prefix(), comment.pull_placeholder(), comment.head_key()), (Some("bot/"), Some("number"), None));
        assert_eq!((open.head_prefix(), open.pull_placeholder(), open.head_key()), (Some("bot/"), None, Some("head")));
        for other in ["github.pr", "git.push"] {
            let c = &cfg.capabilities[other];
            assert_eq!((c.head_prefix(), c.pull_placeholder(), c.head_key()), (None, None, None));
        }

        // The prefix is required by either of the other two, and means nothing alone.
        assert!(own_problems("github_pull_head_prefix = \"bot/\"\n", "").contains("need github_pull_head_prefix"));
        assert!(open_problems("github_pull_head_prefix = \"bot/\"\n", "").contains("need github_pull_head_prefix"));
        assert!(own_problems("github_pull_placeholder = \"number\"\n", "").contains("github_pull_head_prefix: it holds nothing alone"));
        assert!(open_problems("github_pull_head_key = \"head\"\n", "").contains("github_pull_head_prefix: it holds nothing alone"));
        assert_eq!(own_problems("github_pull_head_prefix = \"bot/\"\ngithub_pull_placeholder = \"number\"\n", ""), "");
        // It is held to a push's rules.
        for bad in ["", "/bot/", "bot//", "../", "bot/..", ".bot/", "bot/x.lock/", "bot x/", "bot/*"] {
            let p = own_problems("github_pull_head_prefix = \"bot/\"", &format!("github_pull_head_prefix = {bad:?}"));
            assert!(p.contains("github_pull_head_prefix: what may follow refs/heads/"), "{bad:?}: {p}");
        }
        assert_eq!(own_problems("github_pull_head_prefix = \"bot/\"", "github_pull_head_prefix = \"bot/agent-a/\""), "");
        // Misspelt, it is a key nobody knows.
        assert!(!own_problems("github_pull_head_prefix", "github_pull_branch_prefix").is_empty());

        // The number is taken only where it is a pull request's.
        for template in ["/repos/{owner}/{repo}/pulls/{number}", "/repos/{owner}/{repo}/pulls/{number}/reviews", "/repos/{owner}/{repo}/issues/{number}"] {
            assert_eq!(own_problems("path_template = \"/repos/{owner}/{repo}/issues/{number}/comments\"", &format!("path_template = {template:?}")), "", "{template}");
        }
        for template in [
            // A comment's id.
            "/repos/{owner}/{repo}/issues/comments/{number}",
            "/repos/{owner}/{repo}/pulls/comments/{number}",
            "/repos/{owner}/{repo}/milestones/{number}",
            "/repos/{owner}/{repo}/pulls/{pull}/comments/{number}",
            "/repos/{repo}/{owner}/issues/{number}",
        ] {
            let p = own_problems("path_template = \"/repos/{owner}/{repo}/issues/{number}/comments\"", &format!("path_template = {template:?}"));
            assert!(p.contains("github_pull_placeholder: only where the template begins"), "{template}: {p}");
        }
        // So it is a placeholder of the template, and not the one that names the owner or the repository.
        for placeholder in ["pull", "repo", "owner"] {
            let p = own_problems("github_pull_placeholder = \"number\"", &format!("github_pull_placeholder = {placeholder:?}"));
            assert!(p.contains("github_pull_placeholder: only where the template begins"), "{placeholder}: {p}");
        }
        // The token that asks must be able to read a pull request, at either level.
        assert!(own_problems("permissions = { pull_requests = \"write\" }", "permissions = { issues = \"write\" }").contains("needs pull_requests"));
        assert_eq!(own_problems("permissions = { pull_requests = \"write\" }", "permissions = { pull_requests = \"read\" }"), "");
        // A call that asks GitHub a question is held to a minute's rate: the ceiling in force must
        // have a per_minute, as it always had to. Given, it is taken; left out of a ceiling that
        // leaves another key out too (or of none at all), it is the kind's default; left out of a
        // ceiling written whole as before 2026-12-06, the four keys once required alone, it is
        // none, and the route is refused, as it was then.
        const OWN_CEILING: &str = "ceiling = { per_day = 10, per_minute = 5, concurrent = 1, body_max_bytes = 65536, response_max_bytes = 65536 }";
        let own_with = |ceiling: &str| problems_in(OWN, OWN_CEILING, ceiling);
        assert_eq!(own_with(OWN_CEILING), "");
        assert_eq!(own_with("ceiling = { per_day = 3 }"), "");
        assert_eq!(own_with(""), "");
        let bare = Config::parse(&format!("{BASE}\n{APP}\n{}", OWN.replacen(OWN_CEILING, "", 1))).unwrap();
        assert_eq!(bare.capabilities["github.pr.comment"].ceiling().per_minute, CapKind::HttpRoute.default_ceiling().per_minute);
        assert_eq!(bare.capabilities["github.pr.comment"].ceiling().per_minute, Some(5));
        let p = own_with("ceiling = { per_day = 10, concurrent = 1, body_max_bytes = 65536, response_max_bytes = 65536 }");
        assert!(p.contains("ceiling.per_minute: required with github_pull_placeholder"), "{p}");
        assert!(own_problems("per_minute = 5", "per_minute = 0").contains("ceiling.per_minute: at least 1"));
        // One that asks none is not: there is no number yet.
        assert_eq!(open_problems("methods", "methods"), "");

        // A grant narrows the prefix by `branch_prefix`, so no placeholder has that name there.
        let p = own_problems("path_template = \"/repos/{owner}/{repo}/issues/{number}/comments\"", "path_template = \"/repos/{owner}/{repo}/issues/{number}/{branch_prefix}\"");
        assert!(p.contains("{branch_prefix}: with github_pull_head_prefix that name is the scope's own key"), "{p}");
        assert_eq!(app_problems("path_template = \"/repos/{owner}/{repo}/pulls\"", "path_template = \"/repos/{owner}/{repo}/pulls/{branch_prefix}\""), "");

        // An upstream that is not GitHub's cannot be asked whose pull request it is.
        let api = "[upstreams.api]\nkind = \"http\"\nbase = \"https://api.example.org\"";
        for keys in ["github_pull_head_prefix = \"bot/\"\ngithub_pull_placeholder = \"number\"", "github_pull_head_prefix = \"bot/\"\ngithub_pull_head_key = \"head\"\nbody_keys = [\"head\"]", "github_pull_head_prefix = \"bot/\""] {
            let route = format!("[capabilities.r]\nkind = \"http_route\"\nupstream = \"api\"\nmethods = [\"POST\"]\npath_template = \"/pulls/{{number}}\"\n{keys}\nceiling = {{ per_day = 1, per_minute = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }}");
            assert!(problems(&format!("{api}\n{route}")).contains("belong to a github_app upstream"), "{keys}");
        }
    }

    #[test]
    fn a_grant_may_narrow_a_routes_head_prefix() {
        let cfg = Config::parse(&format!("{BASE}\n{APP}\n{OWN}\n{OPEN}")).unwrap();
        let prefix = |cap: &str, scope: Value| cfg.capabilities[cap].judge(&json!({ "scope": scope })).map(|g| match g.rules {
            Rules::Route { head_prefix, .. } => head_prefix,
            _ => panic!(),
        });
        for cap in ["github.pr.comment", "github.pr.open"] {
            assert_eq!(prefix(cap, json!({"repos": ["example-org/one"]})), Ok(Some("bot/".to_string())), "{cap}");
            assert_eq!(prefix(cap, json!({"repos": ["example-org/one"], "branch_prefix": "bot/agent-a/"})), Ok(Some("bot/agent-a/".to_string())), "{cap}");
            assert_eq!(prefix(cap, json!({"repos": ["example-org/one"], "branch_prefix": "feature/"})), Err(GrantError::OverCeiling), "{cap}");
            assert_eq!(prefix(cap, json!({"repos": ["example-org/one"], "branch_prefix": 7})), Err(GrantError::BadScope), "{cap}");
        }
        // The grant's prefix is the one a body's head is held to.
        let open = &cfg.capabilities["github.pr.open"];
        assert_eq!(open.body_rules(Some("bot/agent-a/")).head, Some(("head".to_string(), "bot/agent-a/".to_string())));
        // A route with no head prefix takes no such key.
        assert_eq!(prefix("github.pr", json!({"repos": ["example-org/one"]})), Ok(None));
        assert_eq!(prefix("github.pr", json!({"repos": ["example-org/one"], "branch_prefix": "bot/"})), Err(GrantError::BadScope));
    }

    #[test]
    fn body_rules_need_body_keys_and_name_only_its_keys() {
        let cfg = Config::parse(&format!("{BASE}\n{APP}\n{OWN}\n{OPEN}")).unwrap();
        let rules = cfg.capabilities["github.pr.comment"].body_rules(Some("bot/"));
        assert_eq!((rules.keys.as_slice(), rules.no_mentions.as_slice(), &rules.head), (&["body".to_string()][..], &["body".to_string()][..], &None));
        assert!(!cfg.capabilities["github.pr"].body_rules(None).any() && !cfg.capabilities["git.push"].body_rules(None).any());

        // No rule on a capability that takes a method with no body.
        for methods in ["[\"GET\"]", "[\"POST\", \"GET\"]", "[\"HEAD\"]", "[\"PATCH\", \"HEAD\"]"] {
            let p = own_problems("methods = [\"POST\"]", &format!("methods = {methods}"));
            assert!(p.contains("GET and HEAD carry none"), "{methods}: {p}");
            let p = open_problems("methods = [\"POST\"]", &format!("methods = {methods}"));
            assert!(p.contains("GET and HEAD carry none"), "{methods}: {p}");
        }
        // With no rule, a GET is as it was.
        let bare = OWN.replacen("body_keys = [\"body\"]\nno_mentions = [\"body\"]\n", "", 1).replacen("methods = [\"POST\"]", "methods = [\"GET\", \"HEAD\"]", 1);
        assert!(Config::parse(&format!("{BASE}\n{APP}\n{bare}")).is_ok());

        // Every other rule needs body_keys.
        assert!(own_problems("body_keys = [\"body\"]\n", "").contains("need body_keys"));
        assert!(own_problems("body_keys = [\"body\"]\nno_mentions = [\"body\"]", "body_values = { state = [\"closed\"] }").contains("need body_keys"));
        assert!(open_problems("body_keys = [\"title\", \"body\", \"head\", \"base\", \"draft\"]\n", "").contains("need body_keys"));
        // Which is never empty, and lists plain keys, each once.
        assert!(own_problems("body_keys = [\"body\"]\nno_mentions = [\"body\"]", "body_keys = []").contains("body_keys: at least one key"));
        assert!(own_problems("no_mentions = [\"body\"]", "no_mentions = []").contains("no_mentions: at least one key"));
        for bad in ["", "a b", "a.b", "a\\\"b", "é"] {
            let p = own_problems("body_keys = [\"body\"]", &format!("body_keys = [\"body\", \"{bad}\"]"));
            assert!(p.contains("body_keys:") && p.contains("is not [A-Za-z0-9_-]{1,64}"), "{bad:?}: {p}");
        }
        assert!(own_problems("body_keys = [\"body\"]", &format!("body_keys = [\"body\", \"{}\"]", "k".repeat(65))).contains("is not [A-Za-z0-9_-]{1,64}"));
        assert!(own_problems("body_keys = [\"body\"]", "body_keys = [\"body\", \"title\", \"body\"]").contains("body_keys: \"body\" is named twice"));
        assert!(own_problems("no_mentions = [\"body\"]", "no_mentions = [\"body\", \"body\"]").contains("no_mentions: \"body\" is named twice"));

        // A rule names only keys of body_keys.
        assert!(own_problems("no_mentions = [\"body\"]", "no_mentions = [\"body\", \"title\"]").contains("no_mentions: \"title\" is not one of body_keys"));
        assert!(own_problems("no_mentions = [\"body\"]", "body_values = { state = [\"closed\"] }").contains("body_values: \"state\" is not one of body_keys"));
        assert!(open_problems("github_pull_head_key = \"head\"", "github_pull_head_key = \"branch\"").contains("github_pull_head_key: not one of body_keys"));
        assert_eq!(own_problems("body_keys = [\"body\"]", "body_keys = [\"body\", \"state\"]\nbody_values = { state = [\"closed\"] }"), "");
        // A key's values are strings, and there are some.
        assert!(own_problems("no_mentions = [\"body\"]", "body_values = { body = [] }").contains("body_values.body: 1 to 32 strings"));
        assert!(!own_problems("no_mentions = [\"body\"]", "body_values = { body = [true] }").is_empty());
        assert!(!own_problems("no_mentions = [\"body\"]", "body_values = { body = \"closed\" }").is_empty());
        assert!(own_problems("no_mentions = [\"body\"]", &format!("body_values = {{ body = [{:?}] }}", "v".repeat(257))).contains("body_values.body: 1 to 32 strings"));

        // body_require: the keys that must be there, plain, once each, and listed.
        assert_eq!(own_problems("body_keys = [\"body\"]", "body_keys = [\"body\", \"state\"]\nbody_require = [\"state\"]"), "");
        assert_eq!(own_problems("body_keys = [\"body\"]", "body_keys = [\"body\", \"state\"]\nbody_require = [\"state\", \"body\"]\nbody_values = { state = [\"closed\"] }"), "");
        assert!(own_problems("body_keys = [\"body\"]", "body_keys = [\"body\"]\nbody_require = []").contains("body_require: at least one key"));
        assert!(own_problems("body_keys = [\"body\"]", "body_keys = [\"body\"]\nbody_require = [\"a b\"]").contains("body_require: \"a b\" is not [A-Za-z0-9_-]{1,64}"));
        assert!(own_problems("body_keys = [\"body\"]", "body_keys = [\"body\"]\nbody_require = [\"body\", \"body\"]").contains("body_require: \"body\" is named twice"));
        assert!(own_problems("body_keys = [\"body\"]", "body_keys = [\"body\"]\nbody_require = [\"state\"]").contains("body_require: \"state\" is not one of body_keys"));
        assert!(own_problems("body_keys = [\"body\"]\nno_mentions = [\"body\"]", "body_require = [\"body\"]").contains("need body_keys"));
        for methods in ["[\"GET\"]", "[\"POST\", \"HEAD\"]"] {
            let p = own_problems("methods = [\"POST\"]", &format!("methods = {methods}\nbody_require = [\"body\"]"));
            assert!(p.contains("GET and HEAD carry none"), "{methods}: {p}");
        }

        // A rule the menu does not have is a key nobody knows.
        assert!(!open_problems("github_pull_head_key = \"head\"", "body_prefixes = { head = \"bot/\" }").is_empty());
        // The rules are an http_route's: any other kind refuses the keys as unknown.
        assert!(!app_problems("branch_prefix = \"bot/\"", "branch_prefix = \"bot/\"\nbody_keys = [\"x\"]").is_empty());
        assert!(!problems("[capabilities.\"t.x\"]\nkind = \"backend\"\nupstream = \"notes\"\nmethods = [\"POST\"]\nallow_prefixes = [\"/\"]\nno_mentions = [\"body\"]\nceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }").is_empty());
        // On an upstream that is not GitHub's they hold as well.
        let api = "[upstreams.api]\nkind = \"http\"\nbase = \"https://api.example.org\"";
        let route = "[capabilities.r]\nkind = \"http_route\"\nupstream = \"api\"\nmethods = [\"POST\"]\npath_template = \"/notes\"\nbody_keys = [\"text\", \"kind\"]\nno_mentions = [\"text\"]\nbody_values = { kind = [\"note\"] }\nceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }";
        assert_eq!(problems(&format!("{api}\n{route}")), "");
    }

    #[test]
    fn a_menus_repos_are_a_ceiling_and_its_owners_are_installed() {
        assert_eq!(app_problems("branch_prefix = \"bot/\"", "branch_prefix = \"bot/\"\nrepos = [\"example-org/one\", \"example-org/*\"]"), "");
        assert!(app_problems("branch_prefix = \"bot/\"", "branch_prefix = \"bot/\"\nrepos = [\"other/one\"]").contains("no installation for \"other\""));
        assert!(app_problems("branch_prefix = \"bot/\"", "branch_prefix = \"bot/\"\nrepos = [\"example-org/o*\"]").contains("owner/repo"));
        assert!(app_problems("branch_prefix = \"bot/\"", "branch_prefix = \"../\"").contains("branch_prefix"));
        assert!(app_problems("branch_prefix = \"bot/\"", "tag_prefix = \"v\"").contains("allow_tags is not"));
        assert!(app_problems("branch_prefix = \"bot/\"", "protected_refs = [\"main\"]").contains("not a full ref name"));

        let cfg = Config::parse(&format!("{BASE}\n{}", APP.replacen("branch_prefix = \"bot/\"", "branch_prefix = \"bot/\"\nrepos = [\"example-org/one\"]", 1))).unwrap();
        let push = &cfg.capabilities["git.push"];
        assert!(push.judge(&json!({"scope": {"repos": ["example-org/one"]}})).is_ok());
        assert_eq!(push.judge(&json!({"scope": {"repos": ["example-org/two"]}})), Err(GrantError::OverCeiling));
        assert_eq!(push.judge(&json!({"scope": {"repos": ["example-org/*"]}})), Err(GrantError::OverCeiling));
        assert_eq!(push.judge(&json!({})), Err(GrantError::BadScope), "a git grant says which repositories");
        let pr = &cfg.capabilities["github.pr"];
        assert_eq!(pr.judge(&json!({})), Err(GrantError::BadScope), "and so does a route that names one");
        assert_eq!(pr.judge(&json!({"scope": {"repos": ["example-org/one"], "ownr": ["x"]}})), Err(GrantError::BadScope), "a key the gateway would not enforce is refused");
        assert!(cfg.capabilities["notes.read"].judge(&json!({"scope": {"anything": 1}})).is_ok(), "a backend's scope is its tool's to read");
    }

    /// A `backend` and an `http_route` with no ceiling at all.
    const BARE: &str = r#"
[upstreams.api]
kind = "http"
base = "https://api.example.org"
[capabilities."tool.call"]
kind = "backend"
upstream = "notes"
methods = ["POST"]
allow_prefixes = ["/"]
[capabilities."api.read"]
kind = "http_route"
upstream = "api"
methods = ["GET"]
path_template = "/items"
"#;

    /// APP's `git_push` ceiling, as APP gives it.
    const PUSH_CEILING: &str = "ceiling = { per_day = 10, concurrent = 1, pack_max_bytes = 1048576, response_max_bytes = 65536 }";

    /// APP, with `given` in the `git_push`'s ceiling in place of what APP gives.
    fn push_with(given: &str) -> String {
        APP.replacen(PUSH_CEILING, &format!("ceiling = {{ {given} }}"), 1)
    }

    /// APP's two git kinds, without their ceilings.
    fn bare_git() -> String {
        APP.replacen(PUSH_CEILING, "", 1).replacen("ceiling = { per_day = 10, concurrent = 1, body_max_bytes = 65536, response_max_bytes = 1048576 }", "", 1)
    }

    /// The owner's table (docs/cap.md, *Each kind's default ceiling*; the decision of
    /// 2026-12-06): a kind, and its five numbers as a ceiling is written.
    const DEFAULTS: [(CapKind, u64, u64, u32, u64, u64); 5] = [
        (CapKind::Backend, 200, 10, 2, 65536, 1048576),
        (CapKind::HttpApi, 50, 5, 2, 65536, 1048576),
        (CapKind::HttpRoute, 50, 5, 2, 65536, 1048576),
        (CapKind::GitPush, 100, 10, 2, 16777216, 1048576),
        (CapKind::GitFetch, 200, 20, 4, 2097152, 268435456),
    ];

    #[test]
    fn each_kinds_default_ceiling_is_the_owners_table_and_none_of_it_is_unlimited() {
        // The owner chose these: strict rates and sizes a tool can work with. Nothing here is
        // read from the example menu.
        for (kind, per_day, per_minute, concurrent, body, response) in DEFAULTS {
            let c = kind.default_ceiling();
            assert_eq!((c.per_day, c.per_minute, c.concurrent, c.body_max_bytes, c.response_max_bytes), (per_day, Some(per_minute), concurrent, body, response), "{}", kind.name());
            assert!(
                c.per_day >= 1 && c.per_minute.is_some_and(|m| m >= 1) && c.concurrent >= 1 && (1..=BODY_CEILING).contains(&c.body_max_bytes) && (1..=RESPONSE_CEILING).contains(&c.response_max_bytes),
                "{}: a default is a ceiling the rules take",
                kind.name()
            );
        }
        assert_eq!((CapKind::Backend.name(), CapKind::HttpRoute.name(), CapKind::GitPush.name(), CapKind::GitFetch.name()), ("backend", "http_route", "git_push", "git_fetch"));
    }

    #[test]
    fn a_clients_own_capability_takes_the_own_table_and_a_written_key_wins() {
        // Every own kind takes the same host defaults; the menu retains its table.
        for kind in [CapKind::Backend, CapKind::HttpApi, CapKind::HttpRoute, CapKind::GitPush, CapKind::GitFetch] {
            let want = Ceiling { per_day: kind.default_ceiling().per_day, per_minute: None, concurrent: 64, body_max_bytes: BODY_CEILING, response_max_bytes: RESPONSE_CEILING, max_secs: MAX_SECS as u64 };
            assert_eq!(kind.default_own_ceiling(), want, "{}", kind.name());
            assert_eq!(want.per_day, kind.default_ceiling().per_day, "{}: the menu's daily number, never applied", kind.name());
            assert_eq!(MAX_SECS, 3600, "the check's maximum, said in the fault message");
            // A ceiling with nothing written: every key the own table's for an own
            // capability, the menu's for a menu one, as before.
            let none = CeilingSpec::default();
            assert_eq!(none.resolve_own(kind), want, "{}", kind.name());
            assert_eq!(none.resolve(kind), kind.default_ceiling(), "{}: the menu's table still fills the menu's", kind.name());
            // A key the part writes wins; the rest are the own table's.
            let written = CeilingSpec { per_minute: Some(30), ..CeilingSpec::default() };
            assert_eq!(written.resolve_own(kind), Ceiling { per_minute: Some(30), ..want }, "{}: per_minute = 30 holds 30 a minute", kind.name());
            assert_eq!(written.resolve(kind), Ceiling { per_minute: Some(30), ..kind.default_ceiling() }, "{}: and the menu's for the rest", kind.name());
        }
    }

    /// `c` with `key` (as a ceiling is written it; a push's name for its body) at the
    /// kind's default.
    fn at_default(c: Ceiling, kind: CapKind, key: &str) -> Ceiling {
        let d = kind.default_ceiling();
        match key {
            "per_day" => Ceiling { per_day: d.per_day, ..c },
            "per_minute" => Ceiling { per_minute: d.per_minute, ..c },
            "concurrent" => Ceiling { concurrent: d.concurrent, ..c },
            "body_max_bytes" | "pack_max_bytes" => Ceiling { body_max_bytes: d.body_max_bytes, ..c },
            "response_max_bytes" => Ceiling { response_max_bytes: d.response_max_bytes, ..c },
            "max_secs" => Ceiling { max_secs: d.max_secs, ..c },
            _ => unreachable!(),
        }
    }

    /// `spec` with `key` left out.
    fn without(spec: CeilingSpec, key: &str) -> CeilingSpec {
        match key {
            "per_day" => CeilingSpec { per_day: None, ..spec },
            "per_minute" => CeilingSpec { per_minute: None, ..spec },
            "concurrent" => CeilingSpec { concurrent: None, ..spec },
            "body_max_bytes" | "pack_max_bytes" => CeilingSpec { body_max_bytes: None, ..spec },
            "response_max_bytes" => CeilingSpec { response_max_bytes: None, ..spec },
            "max_secs" => CeilingSpec { max_secs: None, ..spec },
            _ => unreachable!(),
        }
    }

    /// A push's body key, as its menus name it.
    fn body_key(kind: CapKind) -> &'static str {
        if kind == CapKind::GitPush { "pack_max_bytes" } else { "body_max_bytes" }
    }

    /// A key of a ceiling as `kind`'s menu names it.
    fn written(kind: CapKind, key: &'static str) -> &'static str {
        if key == "body_max_bytes" { body_key(kind) } else { key }
    }

    #[test]
    fn a_key_left_out_is_the_kinds_whatever_the_others_say() {
        const KEYS: [&str; 6] = ["per_day", "per_minute", "concurrent", "body_max_bytes", "response_max_bytes", "max_secs"];
        for (kind, ..) in DEFAULTS {
            let d = kind.default_ceiling();
            // A ceiling no key of which is the default's, so that a `resolve` that gave the
            // whole default, or the default of a key that was given, is seen.
            let other = Ceiling { per_day: d.per_day + 1, per_minute: d.per_minute.map(|m| m + 1), concurrent: d.concurrent + 1, body_max_bytes: d.body_max_bytes + 1, response_max_bytes: d.response_max_bytes + 1, max_secs: d.max_secs + 1 };
            let whole = CeilingSpec::from(other);
            assert_eq!(whole.resolve(kind), other, "{}: written whole, nothing is a default", kind.name());
            assert_eq!(whole.defaulted(kind), Vec::<&str>::new(), "{}", kind.name());
            for key in KEYS {
                let one = without(whole, key);
                // The four keys required before 2026-12-06 given and per_minute left out: no
                // minute's limit, as then. Any other key left out: the kind's number, and only it.
                let want = if key == "per_minute" { Ceiling { per_minute: None, ..other } } else { at_default(other, kind, key) };
                assert_ne!(want, other, "{}: {key}: the default is not told from what was given", kind.name());
                assert_eq!(one.resolve(kind), want, "{}: {key} left out", kind.name());
                let defaulted: Vec<&str> = if key == "per_minute" { Vec::new() } else { vec![written(kind, key)] };
                assert_eq!(one.defaulted(kind), defaulted, "{}: {key} left out", kind.name());
                assert_eq!(one.whole_as_before(), key == "per_minute" || key == "max_secs", "{}: {key}", kind.name());
                // per_minute and another key left out: both are the kind's, and only those two.
                if key != "per_minute" && key != "max_secs" {
                    let two = without(one, "per_minute");
                    assert!(!two.whole_as_before());
                    assert_eq!(two.resolve(kind), at_default(want, kind, "per_minute"), "{}: {key} and per_minute left out", kind.name());
                    let both = ["per_day", "per_minute", "concurrent", body_key(kind), "response_max_bytes"];
                    assert_eq!(two.defaulted(kind), both.iter().copied().filter(|k| *k == written(kind, key) || *k == "per_minute").collect::<Vec<_>>(), "{}: {key} and per_minute left out", kind.name());
                }
            }
        }
    }

    #[test]
    fn a_ceiling_written_whole_as_before_keeps_its_meaning() {
        // Before 2026-12-06 the four keys were required and per_minute meant "no limit": a
        // ceiling that says so still means it, for each kind, and takes nothing from the default.
        let old = CeilingSpec { per_day: Some(500), per_minute: None, concurrent: Some(4), body_max_bytes: Some(1), response_max_bytes: Some(65536), max_secs: None };
        let then = Ceiling { per_day: 500, per_minute: None, concurrent: 4, body_max_bytes: 1, response_max_bytes: 65536, max_secs: 600 };
        for (kind, ..) in DEFAULTS {
            assert!(old.whole_as_before(), "{}", kind.name());
            assert_eq!(old.resolve(kind), then, "{}", kind.name());
            assert_eq!(old.defaulted(kind), ["max_secs"], "{}: max_secs took the default", kind.name());
            assert_eq!(
                old.report("capabilities.\"old\"", kind),
                format!("capabilities.\"old\": ceiling in force: per_day = 500, per_minute = none, concurrent = 4, {} = 1, response_max_bytes = 65536, max_secs = 600; from the {} default: max_secs", body_key(kind), kind.name())
            );
            // With per_minute, it is a ceiling written whole now, as given.
            assert_eq!(CeilingSpec { per_minute: Some(7), ..old }.resolve(kind), Ceiling { per_minute: Some(7), ..then });
            // With any of the four left out, per_minute left out is the kind's number, and
            // that key is the kind's too.
            for key in ["per_day", "concurrent", "body_max_bytes", "response_max_bytes"] {
                let partial = without(old, key);
                assert!(!partial.whole_as_before(), "{}: {key}", kind.name());
                assert_eq!(partial.resolve(kind), at_default(at_default(then, kind, "per_minute"), kind, key), "{}: {key}", kind.name());
            }
            // A grant may set a per_minute the kind's default would refuse: the ceiling has none.
            assert_eq!(then.judge(&json!({"limits": {"per_minute": 30}})).unwrap().limits.per_minute, Some(30));
            assert_eq!(old.resolve(kind).judge(&json!({"limits": {"per_minute": 30}})).unwrap().limits.per_minute, Some(30), "{}", kind.name());
        }
        // From config text: an old http_route's ceiling, whole under the old rule, and a grant
        // above the kind's 5 a minute: it holds, as it did.
        let caller = "[host_callers.a]\nlisten = { path = \"/run/hostside-gateway/a.sock\", uid = 1000 }\n[host_callers.a.grants.\"api.read\"]\nlimits = { per_minute = 30 }\n";
        let old_ceiling = "ceiling = { per_day = 500, concurrent = 4, body_max_bytes = 1, response_max_bytes = 65536 }\n";
        let menu = |ceiling: &str| format!("{}{}", BARE.replacen("path_template = \"/items\"\n", &format!("path_template = \"/items\"\n{ceiling}"), 1), caller);
        let errs = |text: &str| Config::parse(&format!("{BASE}\n{text}")).err().map(|v| v.join("; ")).unwrap_or_default();
        let cfg = Config::parse(&format!("{BASE}\n{}", menu(old_ceiling))).unwrap();
        let cap = &cfg.capabilities["api.read"];
        assert_eq!(cap.ceiling(), then);
        assert_eq!(cap.ceiling_spec().defaulted(CapKind::HttpRoute), ["max_secs"]);
        let said = cfg.ceiling_report().into_iter().find(|l| l.starts_with("capabilities.\"api.read\": ")).unwrap();
        assert_eq!(said, "capabilities.\"api.read\": ceiling in force: per_day = 500, per_minute = none, concurrent = 4, body_max_bytes = 1, response_max_bytes = 65536, max_secs = 600; from the http_route default: max_secs");
        // One of the four left out, or the whole ceiling: per_minute is the kind's, and the grant is over it.
        assert_eq!(errs(&menu("ceiling = { per_day = 500, concurrent = 4, body_max_bytes = 1 }\n")), "host_callers.a.grants.\"api.read\": over_ceiling");
        assert_eq!(errs(&menu("")), "host_callers.a.grants.\"api.read\": over_ceiling");
    }

    #[test]
    fn a_capability_with_no_ceiling_holds_its_kinds() {
        let cfg = Config::parse(&format!("{BASE}\n{BARE}\n{}", bare_git())).unwrap();
        for (name, kind) in [("tool.call", CapKind::Backend), ("api.read", CapKind::HttpRoute), ("git.push", CapKind::GitPush), ("git.fetch", CapKind::GitFetch)] {
            let cap = &cfg.capabilities[name];
            assert_eq!(cap.kind(), kind, "{name}");
            assert!(!cap.ceiling_spec().whole_as_before(), "{name}: no ceiling is not one written whole");
            assert_eq!(cap.ceiling(), kind.default_ceiling(), "{name}: no ceiling, the kind's");
            assert_eq!(cap.ceiling().max_secs, 600, "{name}: every kind defaults to 600 seconds");
            assert!(cap.ceiling().per_minute.is_some(), "{name}: never unlimited");
            assert_eq!(cap.ceiling_spec().defaulted(kind), ["per_day", "per_minute", "concurrent", body_key(kind), "response_max_bytes", "max_secs"], "{name}");
        }
        // A grant is judged against it as against any ceiling: at or under, never over.
        let bare = &cfg.capabilities["tool.call"];
        let d = CapKind::Backend.default_ceiling();
        let (day, minute, concurrent, body, response) = (d.per_day, d.per_minute.unwrap(), d.concurrent, d.body_max_bytes, d.response_max_bytes);
        let at = bare.judge(&json!({"limits": {"per_day": day, "per_minute": minute, "concurrent": concurrent, "body_max_bytes": body, "response_max_bytes": response}})).unwrap();
        assert_eq!(at.limits, Effective { per_day: Some(day), per_minute: Some(minute), concurrent, body_max_bytes: body, response_max_bytes: response, max_secs: d.max_secs });
        assert_eq!(bare.judge(&json!({})).unwrap().limits, at.limits, "left out, a limit is the ceiling's");
        for (over, key) in [
            (json!({"limits": {"per_day": day + 1}}), "per_day"),
            (json!({"limits": {"per_minute": minute + 1}}), "per_minute"),
            (json!({"limits": {"concurrent": concurrent + 1}}), "concurrent"),
            (json!({"limits": {"body_max_bytes": body + 1}}), "body_max_bytes"),
            (json!({"limits": {"response_max_bytes": response + 1}}), "response_max_bytes"),
        ] {
            assert_eq!(bare.judge(&over), Err(GrantError::OverCeiling), "{key}");
        }
        // An empty table is no ceiling.
        let empty = Config::parse(&format!("{BASE}\n{}", BARE.replacen("allow_prefixes = [\"/\"]\n", "allow_prefixes = [\"/\"]\nceiling = {}\n", 1))).unwrap();
        assert_eq!(empty.capabilities["tool.call"].ceiling(), CapKind::Backend.default_ceiling());
        assert_eq!(empty.capabilities["tool.call"].ceiling_spec().defaulted(CapKind::Backend), ["per_day", "per_minute", "concurrent", "body_max_bytes", "response_max_bytes", "max_secs"]);
    }

    #[test]
    fn a_partial_ceiling_takes_what_is_given_and_the_default_of_the_rest() {
        // Lowered, and raised: an operator may move any key either way.
        let d = CapKind::Backend.default_ceiling();
        for (given, per_day, response) in [("per_day = 50", 50, d.response_max_bytes), ("per_day = 5000, response_max_bytes = 2097152", 5000, 2097152)] {
            let text = BARE.replacen("allow_prefixes = [\"/\"]\n", &format!("allow_prefixes = [\"/\"]\nceiling = {{ {given} }}\n"), 1);
            let cap = &Config::parse(&format!("{BASE}\n{text}")).unwrap().capabilities["tool.call"];
            assert_eq!(cap.ceiling(), Ceiling { per_day, response_max_bytes: response, ..d }, "{given}");
            let mut defaulted = vec!["per_minute", "concurrent", "body_max_bytes"];
            if given == "per_day = 50" {
                defaulted.push("response_max_bytes");
            }
            defaulted.push("max_secs");
            assert_eq!(cap.ceiling_spec().defaulted(CapKind::Backend), defaulted, "{given}");
        }
        // A push's key, by a push's name and by the other.
        let cfg = Config::parse(&format!("{BASE}\n{}", push_with("pack_max_bytes = 1024"))).unwrap();
        let push = &cfg.capabilities["git.push"];
        assert_eq!(push.ceiling(), Ceiling { body_max_bytes: 1024, ..CapKind::GitPush.default_ceiling() });
        assert_eq!(push.ceiling_spec().defaulted(CapKind::GitPush), ["per_day", "per_minute", "concurrent", "response_max_bytes", "max_secs"]);
        let other = Config::parse(&format!("{BASE}\n{}", push_with("body_max_bytes = 1024"))).unwrap();
        assert_eq!(other.capabilities["git.push"].ceiling(), push.ceiling());
        // An http_route's and a git_fetch's: each with keys given, and the rest of the kind's.
        let route = BARE.replacen("path_template = \"/items\"\n", "path_template = \"/items\"\nceiling = { per_minute = 1, response_max_bytes = 65536 }\n", 1);
        let fetch = bare_git().replacen("permissions = { contents = \"read\" }\n", "permissions = { contents = \"read\" }\nceiling = { concurrent = 8 }\n", 1);
        let cfg = Config::parse(&format!("{BASE}\n{route}\n{fetch}")).unwrap();
        assert_eq!(cfg.capabilities["api.read"].ceiling(), Ceiling { per_minute: Some(1), response_max_bytes: 65536, ..CapKind::HttpRoute.default_ceiling() });
        assert_eq!(cfg.capabilities["api.read"].ceiling_spec().defaulted(CapKind::HttpRoute), ["per_day", "concurrent", "body_max_bytes", "max_secs"]);
        assert_eq!(cfg.capabilities["git.fetch"].ceiling(), Ceiling { concurrent: 8, ..CapKind::GitFetch.default_ceiling() });
        assert_eq!(cfg.capabilities["git.fetch"].ceiling_spec().defaulted(CapKind::GitFetch), ["per_day", "per_minute", "body_max_bytes", "response_max_bytes", "max_secs"]);
        // A ceiling written whole has nothing defaulted.
        let whole = Config::parse(BASE).unwrap();
        assert_eq!(whole.capabilities["notes.read"].ceiling_spec().defaulted(CapKind::Backend), ["max_secs"]);
        assert_eq!(whole.capabilities["notes.read"].ceiling(), Ceiling { per_day: 100, per_minute: Some(10), concurrent: 2, body_max_bytes: 1024, response_max_bytes: 65536, max_secs: 600 });
        // The rules hold on what is in force, and a key nobody knows is an error, not a default.
        let t = |ceiling: &str| format!("[capabilities.t]\nkind = \"backend\"\nupstream = \"notes\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/\"]\nceiling = {{ {ceiling} }}");
        assert!(problems(&t("per_day = 0")).contains("ceiling.per_day: at least 1"));
        assert!(problems(&t("per_day = 1, body_max_bytes = 16777217")).contains("ceiling.body_max_bytes: 1 to"));
        assert!(problems(&t("per_hour = 2")).contains("per_hour"));
        for value in ["0", "3601", "-1", "\"one\"", "1.5"] {
            let p = problems(&t(&format!("max_secs = {value}")));
            assert!(p.contains("capabilities.\"t\".ceiling.max_secs"), "{value}: {p}");
        }
        assert!(Config::parse(&format!("{BASE}\n{}", t("max_secs = 1"))).is_ok());
        assert!(Config::parse(&format!("{BASE}\n{}", t("max_secs = 3600"))).is_ok());
        assert!(problems(&t("per_day = 1, per_minute = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1, per_hour = 2")).contains("per_hour"));
        // `per_minute = 0` is refused, and the advice is true: left out, it is taken (the kind's
        // number, or none in a ceiling written whole as before), never an error of its own.
        assert!(problems(&t("per_minute = 0")).contains("ceiling.per_minute: at least 1, or leave it out"));
        assert!(!problems(&t("per_day = 1")).contains("per_minute"));
        assert!(!problems(&t("per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1")).contains("per_minute"));
    }

    #[test]
    fn check_config_shows_each_ceiling_in_force_and_its_defaulted_keys() {
        let text = BARE.replacen("allow_prefixes = [\"/\"]\n", "allow_prefixes = [\"/\"]\nceiling = { per_day = 50 }\n", 1);
        let git = bare_git().replacen("allow_update_existing = true\n", "allow_update_existing = true\nceiling = { pack_max_bytes = 1024 }\n", 1);
        let cfg = Config::parse(&format!("{BASE}\n{text}\n{git}")).unwrap();
        assert_eq!(
            cfg.ceiling_report(),
            [
                "capabilities.\"api.read\": ceiling in force: per_day = 50, per_minute = 5, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 1048576, max_secs = 600; from the http_route default: per_day, per_minute, concurrent, body_max_bytes, response_max_bytes, max_secs",
                "capabilities.\"git.fetch\": ceiling in force: per_day = 200, per_minute = 20, concurrent = 4, body_max_bytes = 2097152, response_max_bytes = 268435456, max_secs = 600; from the git_fetch default: per_day, per_minute, concurrent, body_max_bytes, response_max_bytes, max_secs",
                "capabilities.\"git.push\": ceiling in force: per_day = 100, per_minute = 10, concurrent = 2, pack_max_bytes = 1024, response_max_bytes = 1048576, max_secs = 600; from the git_push default: per_day, per_minute, concurrent, response_max_bytes, max_secs",
                "capabilities.\"github.pr\": ceiling in force: per_day = 10, per_minute = none, concurrent = 1, body_max_bytes = 65536, response_max_bytes = 65536, max_secs = 600; from the http_route default: max_secs",
                "capabilities.\"notes.read\": ceiling in force: per_day = 100, per_minute = 10, concurrent = 2, body_max_bytes = 1024, response_max_bytes = 65536, max_secs = 600; from the backend default: max_secs",
                "capabilities.\"tool.call\": ceiling in force: per_day = 50, per_minute = 10, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 1048576, max_secs = 600; from the backend default: per_minute, concurrent, body_max_bytes, response_max_bytes, max_secs",
            ]
        );
    }

    #[test]
    fn a_host_callers_limit_is_a_whole_number_as_toml_writes_it() {
        // HS-120's review: `nan` is a TOML float, and as JSON it is `null`, which `Limits`
        // reads as a limit left out, and the ceiling applies in its place. Refused where the
        // value is still TOML's, naming the caller, the grant and the key.
        const CALLER: &str = "[host_callers.a]\nlisten = { path = \"/run/hostside-gateway/a.sock\", uid = 1000 }\n[host_callers.a.grants.\"notes.read\"]\nlimits = { {} }\n";
        for (limits, key) in [
            ("per_day = nan", "per_day"),
            ("per_day = inf", "per_day"),
            ("per_day = -inf", "per_day"),
            ("per_day = 1979-05-27", "per_day"),
            ("per_day = 1.5", "per_day"),
            ("per_day = 5, per_minute = nan", "per_minute"),
            ("per_day = \"5\"", "per_day"),
        ] {
            assert_eq!(
                problems(&CALLER.replacen("{}", limits, 1)),
                format!("host_callers.a.grants.\"notes.read\".limits.{key}: a limit is a whole number, as TOML writes one (a float, nan and inf among them, or a datetime, is not: as JSON it would be a limit left out)"),
                "{limits}"
            );
        }
        // The old table name is read the same.
        assert!(problems(&CALLER.replacen("{}", "per_day = nan", 1))
            .starts_with("host_callers.a.grants.\"notes.read\".limits.per_day: a limit is a whole number"));
        // A whole number is the judge's, as before: 0 is under 1.
        assert_eq!(problems(&CALLER.replacen("{}", "per_day = 0", 1)), "host_callers.a.grants.\"notes.read\": bad_limits");
        // What TOML's `nan` is as JSON, and what the type makes of it: a limit left out, taken
        // with the ceiling's number. That reading of a registration is as it always was (the
        // rule of this ticket: the config files refuse, the runner's word is not judged here),
        // and is the reason the value is refused where it is still TOML's.
        let trap: serde_json::Value = toml::from_str::<toml::Value>("limits = { per_day = nan }").unwrap()["limits"].clone().try_into().unwrap();
        assert_eq!(trap, json!({"per_day": null}));
        assert!(serde_json::from_value::<Limits>(trap.clone()).is_ok());
        let notes = &Config::parse(BASE).unwrap().capabilities["notes.read"];
        assert_eq!(notes.judge(&json!({"limits": trap})).unwrap().limits.per_day, Some(100), "the ceiling's number, in its place");
    }

    #[test]
    fn a_limits_that_is_not_a_table_is_refused_by_the_config() {
        // HS-120's recheck: `limits = [nan, 1, 1, 1, 1]` loaded. serde's form of a struct reads a
        // sequence as the keys in order, and the `nan`, as JSON `null`, as a `per_day` left out:
        // the ceiling's number applied in place of the array's first item. Refused where the
        // value is still TOML's, naming the caller, the grant and the key. (The type that reads
        // a registration is as it was: `Limits`, serde's derive.)
        const CALLER: &str = "[host_callers.a]\nlisten = { path = \"/run/hostside-gateway/a.sock\", uid = 1000 }\n[host_callers.a.grants.\"notes.read\"]\nlimits = {}\n";
        const NOT_A_TABLE: &str = "a table, as TOML writes one: an array is not taken, its items would be read as the keys in order";
        for limits in ["[nan, 1, 1, 1, 1]", "[1, 2, 3, 4, 5]", "[1]", "[]", "5", "\"x\"", "true", "1979-05-27"] {
            assert_eq!(
                problems(&CALLER.replacen("{}", limits, 1)),
                format!("host_callers.a.grants.\"notes.read\".limits: {NOT_A_TABLE}"),
                "{limits}"
            );
        }
        // The old table name is read the same.
        assert_eq!(
            problems(&CALLER.replacen("{}", "[nan, 1, 1, 1, 1]", 1)),
            format!("host_callers.a.grants.\"notes.read\".limits: {NOT_A_TABLE}")
        );
        // A table of whole numbers is taken, and a whole number is the judge's.
        assert_eq!(problems(&CALLER.replacen("{}", "{ per_day = 50 }", 1)), "");
        assert_eq!(problems(&CALLER.replacen("{}", "{ per_day = 0 }", 1)), "host_callers.a.grants.\"notes.read\": bad_limits");
    }

    #[test]
    fn a_registration_with_a_limit_given_as_null_reads_it_as_left_out() {
        // The rule of HS-120: what the gateway does with a JSON registration from the runner is
        // as on main. A limit given as `null` was read as omitted there, the ceiling's number in
        // its place, and is still (a round of this ticket refused it as `bad_limits`: reverted).
        let cfg = Config::parse(BASE).unwrap();
        let notes = &cfg.capabilities["notes.read"];
        let g = notes.judge(&json!({"limits": {"per_day": null}})).unwrap();
        assert_eq!((g.limits.per_day, g.limits.per_minute, g.limits.concurrent), (Some(100), Some(10), 2));
        let g = notes.judge(&json!({"limits": {"per_day": null, "per_minute": 1}})).unwrap();
        assert_eq!((g.limits.per_day, g.limits.per_minute), (Some(100), Some(1)));
        let g = notes.judge(&json!({"limits": {"per_day": null, "per_minute": null, "concurrent": null, "body_max_bytes": null, "response_max_bytes": null}})).unwrap();
        assert_eq!(g.limits, notes.ceiling().judge(&json!({})).unwrap().limits);
        // The type, as on main: `Option<u64>`'s reading of `null` is `None`.
        assert_eq!(serde_json::from_value::<Limits>(json!({"per_day": null})).unwrap(), Limits { per_day: None, ..Limits::default() });
        assert_eq!(serde_json::from_value::<Limits>(json!({"per_day": 5, "per_minute": null})).unwrap(), Limits { per_day: Some(5), per_minute: None, ..Limits::default() });
    }

    /// The table of the host callers was `agents`. It stops the load with a line naming the
    /// file, the old name and the new one; catches it being read, or called only unknown.
    #[test]
    fn the_old_table_of_the_host_callers_is_refused_by_name() {
        const GONE: &str = "`agents` is now `host_callers`, and the old name is not read: rename it";
        for extra in ["[agents.a]\nlisten = { path = \"/run/a.sock\", uid = 1000 }", "[agents]", "[host_callers.b]\nlisten = { path = \"/run/b.sock\", uid = 1000 }\n[agents]"] {
            assert_eq!(problems(extra), GONE, "{extra}");
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        std::fs::write(&file, format!("{BASE}\n[agents]\n")).unwrap();
        assert_eq!(Config::load(&file).unwrap_err(), [format!("{}: {GONE}", file.display())]);
    }
}
