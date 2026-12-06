//! The gateway's config: the **menu** (docs/cap.md, *The menu*; proposal 0005, `R-15`).
//!
//! A capability does not exist unless it is here, with a ceiling on every
//! count and size (`P-17`). A grant names a capability of the menu, and its
//! limits are at or under the ceiling: a grant above one is refused when it
//! is registered, never clamped.
//!
//! Every table refuses a key it does not know, so a misspelt limit is an
//! error and not a limit that is silently off.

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
use crate::path;
use crate::route::Template;
use crate::scope::{self, RepoSet, Rules};

/// The most a request body may be: the capability front's own cap on a
/// guest's request (`crates/cap-front`, `BODY_MAX`).
pub const BODY_CEILING: u64 = 16 << 20;
/// The most a response may be configured to be.
pub const RESPONSE_CEILING: u64 = 1 << 30;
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
    pub agents: BTreeMap<String, AgentCfg>,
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

fn github_api() -> String {
    "https://api.github.com".into()
}

fn github_git() -> String {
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
        /// pass the address rule (`sb-addr`: global unicast, and none of
        /// this host's own). On: none of that. For a service on this host
        /// or its own network, and for tests.
        #[serde(default)]
        allow_private: bool,
        /// Roots that replace the public ones for this upstream.
        #[serde(default)]
        ca_file: Option<PathBuf>,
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
}

/// A capability of the menu.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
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
        ceiling: Ceiling,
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
        /// and those whose value is one of a few strings.
        #[serde(default)]
        body_values: BTreeMap<String, Vec<String>>,
        ceiling: Ceiling,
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
        ceiling: Ceiling,
    },
    /// `git fetch` and `git clone` from a repository.
    GitFetch {
        upstream: String,
        #[serde(default)]
        description: Option<String>,
        permissions: BTreeMap<String, String>,
        #[serde(default)]
        repos: Option<Vec<String>>,
        ceiling: Ceiling,
    },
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
    pub per_day: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_minute: Option<u64>,
    pub concurrent: u32,
    pub body_max_bytes: u64,
    pub response_max_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCfg {
    pub listen: AgentListen,
    #[serde(default)]
    pub grants: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentListen {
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
        match self {
            UidSpec::Num(n) => Ok(*n),
            UidSpec::Name(name) => {
                if let Ok(n) = name.parse::<u32>() {
                    return Ok(n);
                }
                let c = std::ffi::CString::new(name.as_str()).map_err(|_| format!("user {name:?}: a NUL in it"))?;
                let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
                let mut buf = vec![0u8; 16 << 10];
                let mut out: *mut libc::passwd = std::ptr::null_mut();
                let r = unsafe {
                    libc::getpwnam_r(c.as_ptr(), &mut pw, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut out)
                };
                if r != 0 || out.is_null() {
                    return Err(format!("user {name:?}: no such user"));
                }
                Ok(pw.pw_uid)
            }
        }
    }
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

/// A grant judged: its limits, and its scope as the header will carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub limits: Effective,
    pub scope: Value,
    /// `None` for an empty scope: no header is sent for it.
    pub scope_header: Option<String>,
    /// What the gateway itself enforces of the scope (`crate::scope`).
    pub rules: Rules,
}

impl Ceiling {
    /// A grant's `{scope, limits}` against this ceiling. Both keys may be
    /// absent; nothing else may be present.
    pub fn judge(&self, grant: &Value) -> Result<Grant, GrantError> {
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
                per_day: pick(limits.per_day, self.per_day)?,
                per_minute,
                concurrent: pick(limits.concurrent, self.concurrent)?,
                body_max_bytes: pick(limits.body_max_bytes, self.body_max_bytes)?,
                response_max_bytes: pick(limits.response_max_bytes, self.response_max_bytes)?,
            },
            scope,
            scope_header,
            rules: Rules::Free,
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

fn valid_plain_name(s: &str) -> bool {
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
        || h.starts_with("capability-")
        || h.starts_with("capability_")
        || h.starts_with("x-http-method")
        || h == "x-method-override"
        || REROUTING.contains(&h)
}

/// Headers some servers and proxies route a request by, in place of its own
/// path or host: a caller that set one could move a call off its template, or
/// a tool's request off its prefix, with the credential riding along.
pub(crate) const REROUTING: [&str; 7] = ["x-original-url", "x-rewrite-url", "x-override-url", "x-original-host", "x-host", "x-forwarded", "via"];

impl Capability {
    pub fn kind(&self) -> &'static str {
        match self {
            Capability::Backend { .. } => "backend",
            Capability::HttpRoute { .. } => "http_route",
            Capability::GitPush { .. } => "git_push",
            Capability::GitFetch { .. } => "git_fetch",
        }
    }

    pub fn ceiling(&self) -> &Ceiling {
        match self {
            Capability::Backend { ceiling, .. } | Capability::HttpRoute { ceiling, .. } | Capability::GitPush { ceiling, .. } | Capability::GitFetch { ceiling, .. } => ceiling,
        }
    }

    pub fn upstream(&self) -> &str {
        match self {
            Capability::Backend { upstream, .. } | Capability::HttpRoute { upstream, .. } | Capability::GitPush { upstream, .. } | Capability::GitFetch { upstream, .. } => upstream,
        }
    }

    pub fn description(&self) -> Option<&str> {
        match self {
            Capability::Backend { description, .. }
            | Capability::HttpRoute { description, .. }
            | Capability::GitPush { description, .. }
            | Capability::GitFetch { description, .. } => description.as_deref(),
        }
    }

    /// The menu's own `repos`, as a ceiling on a grant's.
    pub fn repos_ceiling(&self) -> Option<RepoSet> {
        match self {
            Capability::Backend { .. } => None,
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
            Capability::HttpRoute { body_keys: Some(keys), no_mentions, body_values, github_pull_head_key, .. } => BodyRules {
                keys: keys.clone(),
                no_mentions: no_mentions.clone().unwrap_or_default(),
                values: body_values.clone(),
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
        let mut judged = self.ceiling().judge(grant)?;
        let ceiling = self.repos_ceiling();
        judged.rules = match self {
            Capability::Backend { .. } => Rules::Free,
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
        let one = |s: String| vec![s];
        let text = read_owned(path).map_err(one)?;
        let mut root: toml::Table = text.parse().map_err(|e| one(format!("{}: {e}", path.display())))?;
        if let Some(dir) = root.get("conf_dir").and_then(|v| v.as_str()).map(PathBuf::from) {
            owner_writable_only(&dir).map_err(one)?;
            let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
                .map_err(|e| one(format!("{}: {e}", dir.display())))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "toml"))
                .collect();
            files.sort();
            for file in files {
                let text = read_owned(&file).map_err(one)?;
                let part: toml::Table = text.parse().map_err(|e| one(format!("{}: {e}", file.display())))?;
                merge_fragment(&mut root, part, &file).map_err(one)?;
            }
        }
        let cfg: Config = toml::Value::Table(root).try_into().map_err(|e| one(format!("{}: {e}", path.display())))?;
        cfg.check()?;
        Ok(cfg)
    }

    pub fn parse(text: &str) -> Result<Config, Vec<String>> {
        let cfg: Config = toml::from_str(text).map_err(|e| vec![e.to_string()])?;
        cfg.check()?;
        Ok(cfg)
    }

    /// Every rule at once, so one run of `--check-config` shows them all.
    pub fn check(&self) -> Result<(), Vec<String>> {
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
        if let Err(e) = self.listen.runner_uid.resolve() {
            bad.push(format!("listen.runner_uid: {e}"));
        }
        let mut paths: BTreeSet<&Path> = BTreeSet::new();
        let mut listeners: Vec<(String, &Path)> = vec![
            ("listen.front_sock".into(), &self.listen.front_sock),
            ("listen.register_sock".into(), &self.listen.register_sock),
        ];
        for (name, a) in &self.agents {
            listeners.push((format!("agents.{name}.listen.path"), &a.listen.path));
        }
        for (what, p) in &listeners {
            if !p.is_absolute() {
                bad.push(format!("{what}: not an absolute path"));
            }
            if !paths.insert(p) {
                bad.push(format!("{what}: {} is another listener's path", p.display()));
            }
        }
        for (name, up) in &self.upstreams {
            if !valid_plain_name(name) {
                bad.push(format!("upstreams.{name}: a name is ^[a-z0-9][a-z0-9_-]{{0,63}}$"));
            }
            match up {
                Upstream::Unix { socket, timeout_secs } => {
                    if !socket.is_absolute() {
                        bad.push(format!("upstreams.{name}.socket: not an absolute path"));
                    }
                    if paths.contains(socket.as_path()) {
                        bad.push(format!("upstreams.{name}.socket: one of the gateway's own listeners"));
                    }
                    if !(1..=300).contains(timeout_secs) {
                        bad.push(format!("upstreams.{name}.timeout_secs: 1 to 300"));
                    }
                }
                Upstream::Http { base, auth, timeout_secs, allow_private, ca_file } => {
                    check_base(&mut bad, &format!("upstreams.{name}.base"), base, *allow_private);
                    if !(1..=300).contains(timeout_secs) {
                        bad.push(format!("upstreams.{name}.timeout_secs: 1 to 300"));
                    }
                    if let Some(auth) = auth {
                        if !auth.file().is_absolute() {
                            bad.push(format!("upstreams.{name}.auth.file: not an absolute path"));
                        }
                        if let Auth::HeaderFile { header, .. } = auth {
                            let h = header.to_ascii_lowercase();
                            let token = !h.is_empty() && h.len() <= 64 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
                            if !token || (never_forwarded(&h) && h != "authorization") {
                                bad.push(format!("upstreams.{name}.auth.header: {header:?} is not a header a credential goes in"));
                            }
                        }
                    }
                    if ca_file.as_ref().is_some_and(|p| !p.is_absolute()) {
                        bad.push(format!("upstreams.{name}.ca_file: not an absolute path"));
                    }
                }
                Upstream::GithubApp { app_id, installations, private_key_file, api_base, git_base, allow_private, ca_file, timeout_secs } => {
                    if *app_id == 0 {
                        bad.push(format!("upstreams.{name}.app_id: the App's id"));
                    }
                    if installations.is_empty() {
                        bad.push(format!("upstreams.{name}.installations: at least one owner = installation id"));
                    }
                    let mut ids = std::collections::BTreeSet::new();
                    for id in installations.values() {
                        if !ids.insert(*id) {
                            bad.push(format!("upstreams.{name}.installations: installation {id} is named for two owners; an installation is one owner's"));
                        }
                    }
                    for (owner, id) in installations {
                        if scope::owner_name(owner).as_deref() != Some(owner.as_str()) {
                            bad.push(format!("upstreams.{name}.installations: {owner:?} is not a lowercase owner name"));
                        }
                        if *id == 0 {
                            bad.push(format!("upstreams.{name}.installations.{owner}: the installation's id"));
                        }
                    }
                    if !private_key_file.is_absolute() {
                        bad.push(format!("upstreams.{name}.private_key_file: not an absolute path"));
                    }
                    check_base(&mut bad, &format!("upstreams.{name}.api_base"), api_base, *allow_private);
                    check_base(&mut bad, &format!("upstreams.{name}.git_base"), git_base, *allow_private);
                    if ca_file.as_ref().is_some_and(|p| !p.is_absolute()) {
                        bad.push(format!("upstreams.{name}.ca_file: not an absolute path"));
                    }
                    if !(1..=300).contains(timeout_secs) {
                        bad.push(format!("upstreams.{name}.timeout_secs: 1 to 300"));
                    }
                }
            }
        }
        for (name, cap) in &self.capabilities {
            let at = format!("capabilities.{name:?}");
            if !valid_cap_name(name) {
                bad.push(format!("{at}: a name is ^[a-z0-9][a-z0-9._-]{{0,63}}$"));
            }
            let upstream = self.upstreams.get(cap.upstream());
            if upstream.is_none() {
                bad.push(format!("{at}.upstream: no upstream {:?}", cap.upstream()));
            }
            if let Some(d) = cap.description() {
                if d.len() > DESCRIPTION_MAX || d.chars().any(|c| c.is_control()) {
                    bad.push(format!("{at}.description: at most {DESCRIPTION_MAX} bytes, no control characters"));
                }
            }
            let c = cap.ceiling();
            if c.per_day == 0 {
                bad.push(format!("{at}.ceiling.per_day: at least 1"));
            }
            if c.per_minute == Some(0) {
                bad.push(format!("{at}.ceiling.per_minute: at least 1, or leave it out"));
            }
            if c.concurrent == 0 {
                bad.push(format!("{at}.ceiling.concurrent: at least 1"));
            }
            if c.body_max_bytes == 0 || c.body_max_bytes > BODY_CEILING {
                bad.push(format!("{at}.ceiling.body_max_bytes: 1 to {BODY_CEILING}"));
            }
            if c.response_max_bytes == 0 || c.response_max_bytes > RESPONSE_CEILING {
                bad.push(format!("{at}.ceiling.response_max_bytes: 1 to {RESPONSE_CEILING}"));
            }
            match cap {
                Capability::Backend { methods, allow_prefixes, allow_query, allow_query_keys, .. } => {
                    // A tool is believed because its socket admits the gateway's uid alone
                    // (`A-16`). Nothing reached over TCP can check that, so a tool is a
                    // Unix socket and nothing else.
                    if upstream.is_some_and(|u| !matches!(u, Upstream::Unix { .. })) {
                        bad.push(format!("{at}.upstream: a backend's upstream is of kind \"unix\""));
                    }
                    check_methods(&mut bad, &at, methods);
                    if allow_prefixes.is_empty() {
                        bad.push(format!("{at}.allow_prefixes: at least one (\"/\" is every path)"));
                    }
                    for p in allow_prefixes {
                        if p != "/" && !path::canonical(p) {
                            bad.push(format!("{at}.allow_prefixes: {p:?} is not \"/\" or a plain path of whole segments"));
                        }
                    }
                    if *allow_query && !allow_query_keys.is_empty() {
                        bad.push(format!("{at}: allow_query and allow_query_keys are one or the other"));
                    }
                    check_query_keys(&mut bad, &at, allow_query_keys);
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
                    ceiling,
                    ..
                } => {
                    check_methods(&mut bad, &at, methods);
                    check_query_keys(&mut bad, &at, allow_query_keys);
                    check_body_rules(&mut bad, &at, methods, body_keys.as_deref(), no_mentions.as_deref(), body_values, github_pull_head_key.as_deref());
                    let names = match Template::parse(path_template) {
                        Ok(t) => t.placeholders(),
                        Err(e) => {
                            bad.push(format!("{at}.path_template: {e}"));
                            Vec::new()
                        }
                    };
                    for h in allow_headers {
                        let token = !h.is_empty() && h.len() <= 64 && h.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                        if !token || never_forwarded(h) {
                            bad.push(format!("{at}.allow_headers: {h:?} is not a lowercase header a caller may send on"));
                        }
                    }
                    for (key, value) in [("github_owner_placeholder", github_owner_placeholder), ("github_repo_placeholder", github_repo_placeholder)] {
                        if value.as_ref().is_some_and(|v| !names.contains(v)) {
                            bad.push(format!("{at}.{key}: not a placeholder of the template"));
                        }
                    }
                    match upstream {
                        Some(Upstream::GithubApp { installations, .. }) => {
                            if github_owner_placeholder.is_none() || github_repo_placeholder.is_none() {
                                bad.push(format!("{at}: on a github_app upstream, github_owner_placeholder and github_repo_placeholder say which repository a token is for"));
                            }
                            check_permissions(&mut bad, &at, permissions, None);
                            // A route never writes contents: code reaches a repository through
                            // git_push and its judge alone (owner's decision, 2026-12-02). With
                            // contents = "write" a route's token could move or delete any ref
                            // through the REST API, past every rule a push is held to (H-18).
                            if permissions.get("contents").map(String::as_str) == Some("write") {
                                bad.push(format!("{at}.permissions.contents: \"read\" on an http_route; a change to a repository's contents is a git_push's"));
                            }
                            check_repos(&mut bad, &at, repos, installations);
                            if github_pull_head_prefix.is_none() && (github_pull_placeholder.is_some() || github_pull_head_key.is_some()) {
                                bad.push(format!("{at}: github_pull_placeholder and github_pull_head_key need github_pull_head_prefix, the head branches that make a pull request the caller's"));
                            }
                            if let Some(prefix) = github_pull_head_prefix {
                                if github_pull_placeholder.is_none() && github_pull_head_key.is_none() {
                                    bad.push(format!("{at}.github_pull_head_prefix: it holds nothing alone; give github_pull_placeholder (the pull request a call names) or github_pull_head_key (the head of a new one)"));
                                }
                                if !scope::valid_ref_prefix(prefix) {
                                    bad.push(format!("{at}.github_pull_head_prefix: what may follow refs/heads/, e.g. \"bot/\""));
                                }
                                // A grant narrows the prefix by `branch_prefix` in its scope, where a
                                // placeholder's list of values would go.
                                if names.iter().any(|n| n == "branch_prefix") {
                                    bad.push(format!("{at}.path_template: {{branch_prefix}}: with github_pull_head_prefix that name is the scope's own key"));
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
                                    bad.push(format!(
                                        "{at}.github_pull_placeholder: only where the template begins /repos/{{owner}}/{{repo}}/pulls/{{{placeholder}}} or /repos/{{owner}}/{{repo}}/issues/{{{placeholder}}}, by the github_owner_placeholder and github_repo_placeholder: anywhere else the number is not a pull request's"
                                    ));
                                }
                                // Whose pull request it is is asked of GitHub with this
                                // capability's own token: one that cannot read a pull request
                                // could never be told, and every call would be refused.
                                if !permissions.contains_key("pull_requests") {
                                    bad.push(format!("{at}.permissions: the ownership rule reads the pull request with this capability's token, which needs pull_requests (\"read\" or \"write\")"));
                                }
                                // One counted call is up to eight requests to GitHub (the question
                                // and the call, each at most four: twice more while its token is new
                                // and once more with a fresh one after a 401 to an older one,
                                // `plan::send`), against a quota every agent of the
                                // installation shares. Without a minute's limit a day's count could
                                // be spent on it in one burst.
                                if ceiling.per_minute.is_none() {
                                    bad.push(format!("{at}.ceiling.per_minute: required with github_pull_placeholder: each call may cost GitHub up to eight requests, and a day's count must not be spendable in one burst"));
                                }
                            }
                        }
                        Some(Upstream::Http { auth, .. }) => {
                            if github_owner_placeholder.is_some() || github_repo_placeholder.is_some() || !permissions.is_empty() || repos.is_some() {
                                bad.push(format!("{at}: github_*_placeholder, permissions and repos belong to a github_app upstream"));
                            }
                            if github_pull_head_prefix.is_some() || github_pull_placeholder.is_some() || github_pull_head_key.is_some() {
                                bad.push(format!("{at}: github_pull_head_prefix, github_pull_placeholder and github_pull_head_key belong to a github_app upstream"));
                            }
                            // The gateway's value would win at the send, so this is safe; it is
                            // also a menu that says a caller may set the credential's own header.
                            if let Some(Auth::HeaderFile { header, .. }) = auth {
                                if allow_headers.iter().any(|h| h.eq_ignore_ascii_case(header)) {
                                    bad.push(format!("{at}.allow_headers: {header:?} is the header the upstream's credential goes in"));
                                }
                            }
                        }
                        Some(Upstream::Unix { .. }) => bad.push(format!("{at}.upstream: an http_route's upstream is of kind \"http\" or \"github_app\"")),
                        None => {}
                    }
                }
                Capability::GitPush { permissions, repos, branch_prefix, tag_prefix, allow_tags, allow_delete, allow_update_existing, protected_refs, .. } => {
                    match upstream {
                        Some(Upstream::GithubApp { installations, .. }) => {
                            check_permissions(&mut bad, &at, permissions, Some("write"));
                            check_repos(&mut bad, &at, repos, installations);
                        }
                        Some(_) => bad.push(format!("{at}.upstream: a git_push's upstream is of kind \"github_app\"")),
                        None => {}
                    }
                    // A push says which branches it may write. Without a prefix a guest
                    // could write every branch but the protected ones, and only `main`
                    // and `master` are protected unless the menu names more: a release
                    // branch, `gh-pages` or a default branch of another name would be
                    // open (owner's decision, 2026-12-02).
                    if branch_prefix.is_none() {
                        bad.push(format!("{at}.branch_prefix: required; a push names the branches it may write, e.g. \"bot/\""));
                    }
                    for (key, value) in [("branch_prefix", branch_prefix), ("tag_prefix", tag_prefix)] {
                        if value.as_ref().is_some_and(|v| !scope::valid_ref_prefix(v)) {
                            bad.push(format!("{at}.{key}: what may follow refs/heads/ or refs/tags/, e.g. \"bot/\""));
                        }
                    }
                    if tag_prefix.is_some() && !allow_tags {
                        bad.push(format!("{at}.tag_prefix: set, and allow_tags is not"));
                    }
                    // A delete followed by a create moves a ref anywhere: a policy that
                    // deletes is a policy that updates, and must say so (owner's decision,
                    // 2026-12-02).
                    if *allow_delete && !allow_update_existing {
                        bad.push(format!("{at}.allow_delete: a deleted ref can be created again anywhere, so allow_delete needs allow_update_existing = true"));
                    }
                    for r in protected_refs {
                        if !gitpkt::check_ref_format(r) {
                            bad.push(format!("{at}.protected_refs: {r:?} is not a full ref name (refs/heads/…)"));
                        }
                    }
                }
                Capability::GitFetch { permissions, repos, .. } => match upstream {
                    Some(Upstream::GithubApp { installations, .. }) => {
                        check_permissions(&mut bad, &at, permissions, Some("read"));
                        check_repos(&mut bad, &at, repos, installations);
                    }
                    Some(_) => bad.push(format!("{at}.upstream: a git_fetch's upstream is of kind \"github_app\"")),
                    None => {}
                },
            }
        }
        let mut uids: BTreeMap<u32, &str> = BTreeMap::new();
        for (name, a) in &self.agents {
            if !valid_plain_name(name) {
                bad.push(format!("agents.{name}: a name is ^[a-z0-9][a-z0-9_-]{{0,63}}$"));
            }
            match a.listen.uid.resolve() {
                Err(e) => bad.push(format!("agents.{name}.listen.uid: {e}")),
                Ok(0) => bad.push(format!("agents.{name}.listen.uid: not root")),
                Ok(uid) => {
                    if let Some(other) = uids.insert(uid, name) {
                        bad.push(format!("agents.{name}.listen.uid: agent {other} has it"));
                    }
                }
            }
            for (cap, grant) in &a.grants {
                match self.capabilities.get(cap) {
                    None => bad.push(format!("agents.{name}.grants.{cap:?}: not on the menu")),
                    Some(c) => {
                        if let Err(e) = c.judge(grant) {
                            bad.push(format!("agents.{name}.grants.{cap:?}: {e}"));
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

fn check_base(bad: &mut Vec<String>, at: &str, base: &str, allow_private: bool) {
    match Base::parse(base) {
        Err(e) => bad.push(format!("{at}: {e}")),
        Ok(b) if !allow_private && (!b.https || b.is_ip_literal()) => {
            bad.push(format!("{at}: https and a name, unless allow_private = true"));
        }
        Ok(_) => {}
    }
}

fn check_methods(bad: &mut Vec<String>, at: &str, methods: &[String]) {
    if methods.is_empty() {
        bad.push(format!("{at}.methods: at least one"));
    }
    for m in methods {
        if !METHODS.contains(&m.as_str()) {
            bad.push(format!("{at}.methods: {m:?} is not one of {METHODS:?}"));
        }
    }
}

fn check_query_keys(bad: &mut Vec<String>, at: &str, keys: &[String]) {
    for k in keys {
        if k.is_empty() || k.len() > 64 || !k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
            bad.push(format!("{at}.allow_query_keys: {k:?} is not [A-Za-z0-9._-]{{1,64}}"));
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
fn check_body_rules(bad: &mut Vec<String>, at: &str, methods: &[String], keys: Option<&[String]>, no_mentions: Option<&[String]>, values: &BTreeMap<String, Vec<String>>, head_key: Option<&str>) {
    if keys.is_none() && no_mentions.is_none() && values.is_empty() && head_key.is_none() {
        return;
    }
    // A GET or a HEAD carries no body (it is refused one), so on a capability
    // that takes either, a rule would refuse every such call or hold nothing.
    if methods.iter().any(|m| m == "GET" || m == "HEAD") {
        bad.push(format!("{at}: body_keys, no_mentions, body_values and github_pull_head_key go with methods that carry a body, and GET and HEAD carry none"));
    }
    let Some(keys) = keys else {
        bad.push(format!("{at}: no_mentions, body_values and github_pull_head_key need body_keys, the keys a body may have"));
        return;
    };
    let plain = |bad: &mut Vec<String>, name: &str, list: &[String]| {
        if list.is_empty() {
            bad.push(format!("{at}.{name}: at least one key, or leave it out"));
        }
        for (i, k) in list.iter().enumerate() {
            if !body_key(k) {
                bad.push(format!("{at}.{name}: {k:?} is not [A-Za-z0-9_-]{{1,64}}"));
            }
            if list[..i].contains(k) {
                bad.push(format!("{at}.{name}: {k:?} is named twice"));
            }
        }
    };
    plain(bad, "body_keys", keys);
    if let Some(list) = no_mentions {
        plain(bad, "no_mentions", list);
        for k in list.iter().filter(|k| !keys.contains(k)) {
            bad.push(format!("{at}.no_mentions: {k:?} is not one of body_keys"));
        }
    }
    for (k, allowed) in values {
        if !keys.contains(k) {
            bad.push(format!("{at}.body_values: {k:?} is not one of body_keys"));
        }
        if allowed.is_empty() || allowed.len() > 32 || allowed.iter().any(|v| v.len() > 256) {
            bad.push(format!("{at}.body_values.{k}: 1 to 32 strings of at most 256 bytes: the values the key may have"));
        }
    }
    if head_key.is_some_and(|k| !keys.iter().any(|x| x == k)) {
        bad.push(format!("{at}.github_pull_head_key: not one of body_keys"));
    }
}

/// The allowlist as a refusal shows it.
fn allowed_permissions() -> String {
    PERMISSIONS_ALLOWED.iter().map(|(name, levels)| format!("{name} = {}", levels.join("|"))).collect::<Vec<_>>().join(", ")
}

/// A token's permissions: never empty (an empty map would ask for all the
/// installation has), and each one on the allowlist at a level it allows.
/// `contents`: the level a git kind needs of it.
fn check_permissions(bad: &mut Vec<String>, at: &str, permissions: &BTreeMap<String, String>, contents: Option<&str>) {
    if permissions.is_empty() {
        bad.push(format!("{at}.permissions: at least one (a token is minted with these and no others)"));
    }
    for (key, level) in permissions {
        if key.is_empty() || key.len() > 64 || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            bad.push(format!("{at}.permissions: {key:?} is not a permission's name"));
        }
        match PERMISSIONS_ALLOWED.iter().find(|(name, _)| *name == key.as_str()) {
            None => bad.push(format!("{at}.permissions.{key}: not a permission a capability's token may hold (the allowed: {})", allowed_permissions())),
            Some((_, levels)) if !levels.contains(&level.as_str()) => {
                bad.push(format!("{at}.permissions.{key}: {} alone", levels.iter().map(|l| format!("{l:?}")).collect::<Vec<_>>().join(" or ")))
            }
            Some(_) => {}
        }
    }
    match contents {
        Some("write") if permissions.get("contents").map(String::as_str) != Some("write") => bad.push(format!("{at}.permissions: a push needs contents = \"write\"")),
        Some("read") if !permissions.contains_key("contents") => bad.push(format!("{at}.permissions: a fetch needs contents = \"read\"")),
        _ => {}
    }
}

fn check_repos(bad: &mut Vec<String>, at: &str, repos: &Option<Vec<String>>, installations: &BTreeMap<String, u64>) {
    let Some(list) = repos else { return };
    match RepoSet::parse(list) {
        None => bad.push(format!("{at}.repos: a non-empty list of \"owner/repo\" or \"owner/*\"")),
        Some(set) => {
            for owner in set.owners() {
                if !installations.contains_key(owner) {
                    bad.push(format!("{at}.repos: the upstream has no installation for {owner:?}"));
                }
            }
        }
    }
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
/// A link is judged as well as what it leads to.
fn read_owned(p: &Path) -> Result<String, String> {
    use std::io::Read;
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", p.display());
    let link = std::fs::symlink_metadata(p).map_err(|e| at(&e))?;
    let me = unsafe { libc::geteuid() };
    if link.file_type().is_symlink() && link.uid() != 0 && link.uid() != me {
        return Err(at(&format!("a link owned by uid {}, neither root nor the gateway's own", link.uid())));
    }
    let mut file = std::fs::File::open(p).map_err(|e| at(&e))?;
    let md = file.metadata().map_err(|e| at(&e))?;
    if !md.is_file() {
        return Err(at(&"not a regular file"));
    }
    judge_owner(p, &md)?;
    // Where the opened file really is: its directory is judged too.
    let real = std::fs::read_link(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&file))).map_err(|e| at(&e))?;
    if let Some(dir) = real.parent() {
        let dmd = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        judge_owner(dir, &dmd)?;
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|e| at(&e))?;
    Ok(text)
}

fn judge_owner(p: &Path, md: &std::fs::Metadata) -> Result<(), String> {
    if md.mode() & 0o022 != 0 {
        return Err(format!("{}: writable by its group or by others (mode {:o})", p.display(), md.mode() & 0o7777));
    }
    let me = unsafe { libc::geteuid() };
    if md.uid() != 0 && md.uid() != me {
        return Err(format!("{}: owned by uid {}, neither root nor the gateway's own", p.display(), md.uid()));
    }
    Ok(())
}

fn owner_writable_only(p: &Path) -> Result<(), String> {
    // A link is judged as well as what it leads to: whoever may replace the
    // link decides which file is read.
    let link = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if link.file_type().is_symlink() && link.uid() != 0 && link.uid() != unsafe { libc::geteuid() } {
        return Err(format!("{}: a link owned by uid {}, neither root nor the gateway's own", p.display(), link.uid()));
    }
    let md = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if md.mode() & 0o022 != 0 {
        return Err(format!("{}: writable by its group or by others (mode {:o})", p.display(), md.mode() & 0o7777));
    }
    let me = unsafe { libc::geteuid() };
    if md.uid() != 0 && md.uid() != me {
        return Err(format!("{}: owned by uid {}, neither root nor the gateway's own", p.display(), md.uid()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BASE: &str = r#"
db_path = "/var/lib/sb-cap/audit.db"
[listen]
front_sock = "/run/sb-cap/front.sock"
register_sock = "/run/sb-cap/register.sock"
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
            ("[upstreams.again]\nkind = \"unix\"\nsocket = \"/run/sb-cap/front.sock\"".to_string(), "own listeners"),
            ("[upstreams.slow]\nkind = \"unix\"\nsocket = \"/x\"\ntimeout_secs = 0".to_string(), "timeout_secs"),
            ("[agents.a]\nlisten = { path = \"/run/sb-cap/front.sock\", uid = 1000 }".to_string(), "another listener"),
            ("[agents.a]\nlisten = { path = \"/run/a.sock\", uid = 0 }".to_string(), "not root"),
            ("[agents.a]\nlisten = { path = \"/run/a.sock\", uid = 1000 }\n[agents.b]\nlisten = { path = \"/run/b.sock\", uid = 1000 }".to_string(), "has it"),
            ("[agents.a]\nlisten = { path = \"/run/a.sock\", uid = 1000 }\n[agents.a.grants.\"notes.write\"]".to_string(), "not on the menu"),
            ("[agents.a]\nlisten = { path = \"/run/a.sock\", uid = 1000 }\n[agents.a.grants.\"notes.read\"]\nlimits = { per_day = 101 }".to_string(), "over_ceiling"),
        ] {
            let got = problems(&extra);
            assert!(got.contains(needle), "{extra}\n  wanted {needle:?}, got {got:?}");
        }
        // And one that holds.
        assert_eq!(
            problems("[agents.a]\nlisten = { path = \"/run/a.sock\", uid = 1000 }\n[agents.a.grants.\"notes.read\"]\nlimits = { per_day = 100 }"),
            ""
        );
    }

    #[test]
    fn a_grant_inherits_narrows_and_never_widens() {
        let c = Ceiling { per_day: 100, per_minute: Some(10), concurrent: 2, body_max_bytes: 1024, response_max_bytes: 4096 };
        let g = c.judge(&json!({})).unwrap();
        assert_eq!(g.limits, Effective { per_day: 100, per_minute: Some(10), concurrent: 2, body_max_bytes: 1024, response_max_bytes: 4096 });
        assert_eq!(g.scope_header, None);
        let g = c.judge(&json!({"scope": {"repos": ["a/b"]}, "limits": {"per_day": 5, "per_minute": 1, "concurrent": 1}})).unwrap();
        assert_eq!((g.limits.per_day, g.limits.per_minute, g.limits.concurrent), (5, Some(1), 1));
        assert_eq!(g.scope_header.as_deref(), Some(r#"{"repos":["a/b"]}"#));
        for (grant, want) in [
            (json!({"limits": {"per_day": 101}}), GrantError::OverCeiling),
            (json!({"limits": {"per_minute": 11}}), GrantError::OverCeiling),
            (json!({"limits": {"concurrent": 3}}), GrantError::OverCeiling),
            (json!({"limits": {"body_max_bytes": 1025}}), GrantError::OverCeiling),
            (json!({"limits": {"response_max_bytes": 4097}}), GrantError::OverCeiling),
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
        std::fs::write(conf_d.join("zz.toml"), "[agents.x]\nlisten = { path = \"/x\", uid = 5 }\n").unwrap();
        assert!(Config::load(&main).unwrap_err().join(" ").contains("alone"));
        std::fs::remove_file(conf_d.join("zz.toml")).unwrap();

        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(conf_d.join("tool.toml"), std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Config::load(&main).unwrap_err().join(" ").contains("writable by its group"));
    }

    /// A GitHub App upstream and one capability of each kind that uses it.
    const APP: &str = r#"
[upstreams.gh]
kind = "github_app"
app_id = 1
installations = { "example-org" = 7 }
private_key_file = "/etc/sb-cap/keys/app.pem"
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
        assert_eq!(push.kind(), "git_push");
        assert_eq!(push.ceiling().body_max_bytes, 1 << 20, "pack_max_bytes is body_max_bytes by a push's name");
        let policy = push.push_policy().unwrap();
        assert_eq!(policy.protected_refs, vec!["refs/heads/main", "refs/heads/master"], "protected unless the menu says otherwise");
        assert!(!policy.allow_delete && !policy.allow_tags && policy.allow_update_existing);
    }

    #[test]
    fn an_upstream_on_a_network_is_https_and_a_name_unless_it_says_private() {
        let http = |base: &str, extra: &str| problems(&format!("[upstreams.api]\nkind = \"http\"\nbase = {base:?}\n{extra}"));
        assert_eq!(http("https://api.example.org", ""), "");
        assert_eq!(http("https://api.example.org/v1", "auth = { kind = \"bearer_file\", file = \"/etc/sb-cap/keys/t\" }"), "");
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
    }

    #[test]
    fn an_installation_is_one_owners() {
        let p = app_problems("installations = { \"example-org\" = 7 }", "installations = { \"example-org\" = 7, \"other-org\" = 7 }");
        assert!(p.contains("named for two owners"), "{p}");
        assert_eq!(app_problems("installations = { \"example-org\" = 7 }", "installations = { \"example-org\" = 7, \"other-org\" = 8 }"), "");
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
        for h in ["authorization", "cookie", "x-forwarded-for", "Content-Type", "capability-agent", "host", "x-http-method-override", "x-http-method", "x-method-override"] {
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
        // A call that asks GitHub a question is held to a minute's rate.
        assert!(own_problems("per_minute = 5, ", "").contains("ceiling.per_minute: required with github_pull_placeholder"));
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
}
