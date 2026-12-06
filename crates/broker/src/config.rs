//! Config file (TOML). Every threshold the spec calls "config" lives here, with
//! the spec's numbers as defaults. A key the broker no longer knows (Vercel's
//! `vercel_api`, `token_file`, `project_id`, `region`, `egress_proxy`: all gone
//! since the broker moved onto the runner) is refused, so an old config fails loudly at `--check-config`.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub db_path: PathBuf,
    /// `127.0.0.1:<port>`; loopback only. Omit to serve no metrics.
    pub metrics_listen: Option<SocketAddr>,
    /// The runners (docs/runner.md), by name: the broker's one way to a guest.
    pub runners: BTreeMap<String, RunnerCfg>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub sweep: SweepCfg,
    /// The private audit (ADR-0009): how long its rows are kept.
    #[serde(default)]
    pub audit: AuditCfg,
    /// Extra secret shapes (regexes, matched over bytes, ASCII mode).
    #[serde(default)]
    pub secret_patterns_extra: Vec<String>,
    /// The operator's control socket (`SPEC.md`, *Control socket*), if the
    /// config has one. Without `[control]` the broker is exactly what it was.
    #[serde(default)]
    pub control: Option<Control>,
    pub cap_groups: BTreeMap<String, CapGroup>,
    pub agents: BTreeMap<String, AgentCfg>,
}

/// A runner: its API on a Unix socket (HTTP/1.1, docs/runner.md), which
/// admits the broker's uid alone.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerCfg {
    pub socket: PathBuf,
    /// Reclaim the runner's stopped, evictable persistent sandboxes (LRU,
    /// SPEC.md *Sweep*) when its state filesystem's free space
    /// (`state_free_bytes`) drops below this, stopping once it reaches
    /// `disk_reclaim_target_bytes` (or no candidates remain). 0: disabled.
    #[serde(default)]
    pub disk_reclaim_below_bytes: i64,
    /// Where reclaiming stops. 0 means `disk_reclaim_below_bytes` itself.
    #[serde(default)]
    pub disk_reclaim_target_bytes: i64,
    /// The same on the runner's total disk bytes (`disks_bytes`, every
    /// guest's disk summed): reclaim when above this, until at or below
    /// `disks_reclaim_target_bytes`. 0: disabled.
    #[serde(default)]
    pub disks_reclaim_above_bytes: i64,
    /// Where reclaiming stops. 0 means `disks_reclaim_above_bytes` itself.
    #[serde(default)]
    pub disks_reclaim_target_bytes: i64,
    /// Never evict a sandbox used more recently than this many seconds.
    #[serde(default = "default_disk_reclaim_min_age")]
    pub disk_reclaim_min_age_secs: i64,
    /// Hard cap on evictions per runner per sweep pass.
    #[serde(default = "default_disk_reclaim_max_per_sweep")]
    pub disk_reclaim_max_per_sweep: i64,
}

fn default_disk_reclaim_min_age() -> i64 {
    3600
}
fn default_disk_reclaim_max_per_sweep() -> i64 {
    4
}

impl RunnerCfg {
    /// `disk_reclaim_target_bytes`, which defaults (0) to
    /// `disk_reclaim_below_bytes`.
    pub fn disk_reclaim_target(&self) -> i64 {
        if self.disk_reclaim_target_bytes == 0 {
            self.disk_reclaim_below_bytes
        } else {
            self.disk_reclaim_target_bytes
        }
    }

    /// `disks_reclaim_target_bytes`, which defaults (0) to
    /// `disks_reclaim_above_bytes`.
    pub fn disks_reclaim_target(&self) -> i64 {
        if self.disks_reclaim_target_bytes == 0 {
            self.disks_reclaim_above_bytes
        } else {
            self.disks_reclaim_target_bytes
        }
    }
}

/// The broker's own limits, over every agent.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Bytes streamed back per response (cmd, logs, a file read) before
    /// cutting it.
    pub stream_byte_cap: u64,
    pub upload_max_bytes: usize,
    pub upload_unpacked_max_bytes: u64,
    /// The most a create's `snapshot_expiry_ms` may be, in ms. 0 (the
    /// default) sets no expiry: a persistent create without an explicit
    /// `snapshot_expiry_ms` gets none, and one that asks is kept as asked.
    pub snapshot_expiration_max_ms: u64,
    /// How long a create's `git clone` may take before the sandbox is
    /// stopped and deleted (`broker_clone_failed`).
    pub clone_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            stream_byte_cap: 16 << 20,
            upload_max_bytes: 32 << 20,
            upload_unpacked_max_bytes: 512 << 20,
            snapshot_expiration_max_ms: 0,
            clone_secs: 120,
        }
    }
}

/// The spec's hard ceiling on vCPUs per sandbox; a cap group may set less.
pub const MAX_VCPUS: i64 = 2;

/// Caps shared by every agent in the group. `None` means not capped.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapGroup {
    pub max_running: Option<i64>,
    #[serde(default = "max_vcpus")]
    pub max_vcpus: i64,
    pub cpu_ms_month: Option<i64>,
    /// Per UTC day.
    pub cpu_ms_day: Option<i64>,
}

fn max_vcpus() -> i64 {
    MAX_VCPUS
}

/// Sweep thresholds, in seconds unless named otherwise. `interval_secs = 0`
/// disables the sweep loop.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SweepCfg {
    pub interval_secs: u64,
    pub idle_secs: i64,
    pub network_open_secs: i64,
    pub network_warn_secs: i64,
    /// Delete a persistent sandbox unused this long — unless its agent
    /// overrides it (`AgentCfg::persistent_unused_secs`). 0 (the default):
    /// idle time alone never deletes one.
    pub persistent_unused_secs: i64,
    pub persistent_warn_secs: i64,
    pub reminder_secs: i64,
    pub starting_stale_secs: i64,
    pub notice_stale_secs: i64,
    /// Wait after a non-persistent sandbox stops before deleting it.
    pub delete_delay_ms: u64,
}

impl Default for SweepCfg {
    fn default() -> Self {
        SweepCfg {
            interval_secs: 120,
            idle_secs: 600,
            network_open_secs: 900,
            network_warn_secs: 300,
            persistent_unused_secs: 0,
            persistent_warn_secs: 86_400,
            // "at least daily": a day minus slack for the sweep interval.
            reminder_secs: 23 * 3600,
            starting_stale_secs: 300,
            notice_stale_secs: 86_400,
            delete_delay_ms: 2000,
        }
    }
}

/// The private audit (ADR-0009, SPEC.md *The audit*).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditCfg {
    /// Rows older than this many days are pruned by the sweep. At least 1:
    /// 0 would keep nothing, and is refused.
    pub retention_days: u32,
}

impl Default for AuditCfg {
    fn default() -> Self {
        AuditCfg { retention_days: 30 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCfg {
    pub cap_group: String,
    pub listen: Listen,
    /// The runner this agent's sandboxes run on (docs/runner.md). G-10: the
    /// agent's setting, never the request's. Optional while one runner is
    /// configured.
    pub runner: Option<String>,
    #[serde(default)]
    pub switch: Switch,
    #[serde(default)]
    pub persistent_allowed: bool,
    #[serde(default)]
    pub max_persistent: i64,
    pub timeout_max_ms: u64,
    /// The create timeout when `timeout_ms` is omitted; `None` keeps
    /// `timeout_max_ms.min(300_000)`.
    #[serde(default)]
    pub timeout_default_ms: Option<u64>,
    pub extend_max_ms: u64,
    /// The most memory a sandbox of this agent may have, in MiB, and what a
    /// create gets when it asks for none. A `mem_mb` over the cap is
    /// `broker_quota` (`cap: "mem"`).
    #[serde(default = "default_mem_max")]
    pub mem_mb_max: i64,
    #[serde(default = "default_mem_default")]
    pub mem_mb_default: i64,
    /// The most workspace a sandbox of this agent may hold, in MiB, and what
    /// a create gets when it asks for none. A `disk_mb` over the cap is
    /// `broker_quota` (`cap: "disk"`).
    #[serde(default = "default_disk_max")]
    pub disk_mb_max: i64,
    #[serde(default = "default_disk_default")]
    pub disk_mb_default: i64,
    /// How many of this agent's sandboxes may hold a disk at once, running
    /// or kept. `None`: `max_persistent` plus the group's running cap (8,
    /// the runner's default slots, when the group has none).
    pub workspaces_max: Option<i64>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileCfg>,
    /// Env names whose values a command's `env` may carry past the
    /// secret-shape check (SPEC.md *Secret-shape check*). Exact,
    /// case-sensitive. Empty (the default): every value is checked.
    #[serde(default)]
    pub secret_env_allow: Vec<String>,
    /// Whether an upload from this agent marks the sandbox tainted (SPEC.md,
    /// *State*). Recorded only; nothing is refused on it.
    #[serde(default = "yes")]
    pub uploads_taint: bool,
    /// How many calls this agent may hold open at once that last as long as
    /// a command runs or its reader reads: an attached command's stream, a
    /// `wait=true` or `wait=<s>` status while it waits, a logs stream, a
    /// file read. One more is refused (`broker_quota`), never queued. The
    /// broker's own calls (watchers, timeouts, the sweep) are never counted.
    #[serde(default = "default_long_calls")]
    pub long_calls_max: usize,
    /// This agent's own idle stop threshold, overriding `[sweep]`'s
    /// `idle_secs`. `Some(0)` disables idle stop for this agent.
    #[serde(default)]
    pub idle_secs: Option<i64>,
    /// This agent's own idle expiry for persistent sandboxes, overriding
    /// `[sweep]`'s `persistent_unused_secs`. `Some(0)`: idle time alone
    /// never deletes this agent's, even under a positive global default.
    #[serde(default)]
    pub persistent_unused_secs: Option<i64>,
    /// Whether this agent's kept workspaces may be reclaimed under disk
    /// pressure (SPEC.md *Sweep*). `false`: the sweep's disk-pressure pass
    /// skips every sandbox of this agent, whatever its age.
    #[serde(default = "yes")]
    pub evictable: bool,
    /// Optional daemon binary path launched at boot by `sb-agent` as the sandbox
    /// user (uid 1000). It holds what every process in its guest holds (ADR-0004).
    #[serde(default)]
    pub daemon_entrypoint: Option<String>,
    /// Optional named read-only bundle image attached at `/opt/bundle`.
    #[serde(default)]
    pub bundle: Option<String>,
    /// Configured capability grants for this agent (`R-10`, default empty `P-7`).
    #[serde(default)]
    pub grants: BTreeMap<String, GrantCfg>,
    /// Named subsets of configured capability grants (`R-10`).
    #[serde(default)]
    pub grant_sets: BTreeMap<String, Vec<String>>,
    /// Default grant set applied on create when neither `grants` nor `grant_set` is passed.
    #[serde(default)]
    pub default_grant_set: Option<String>,
}

/// Per-capability grant configuration (`R-10`, `Q-31`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantCfg {
    /// Defaults to `true` (fail-closed taint accounting, `Q-31`).
    #[serde(default = "yes")]
    pub egress: bool,
    /// Opaque JSON scope forwarded untouched to the capability service (`G-11`).
    #[serde(default = "empty_obj")]
    pub scope: serde_json::Value,
    /// Opaque JSON limits forwarded untouched to the capability service (`G-11`).
    #[serde(default = "empty_obj")]
    pub limits: serde_json::Value,
}

fn empty_obj() -> serde_json::Value {
    serde_json::json!({})
}

/// Capability name check: `1..=64` ASCII bytes, starting with `[a-z0-9]`, rest `[a-z0-9._-]`.
pub fn valid_cap_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

fn default_mem_max() -> i64 {
    1024
}
fn default_mem_default() -> i64 {
    1024
}
fn default_disk_max() -> i64 {
    4096
}
fn default_disk_default() -> i64 {
    2048
}

/// The running cap a group without one is given, for `workspaces_max`'s
/// default: the runner's default `slots`.
pub const UNCAPPED_RUNNING: i64 = 8;

fn yes() -> bool {
    true
}

/// The operator's control socket: a listener of its own, for `sandbox-broker
/// control` and the warden. Its uid is the operator's, never an agent's, and
/// its router is mounted on that one socket alone; the path may not be an
/// agent's. (Proposal 0004, Part A: list, revoke, stop.)
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub listen: Listen,
}

/// `long_calls_max` when config says nothing (2026-11-14). The assistant's tool runs
/// one command at a time and at most one detached command per start; the
/// bot's cap group allows two running sandboxes.
pub const DEFAULT_LONG_CALLS: usize = 24;
/// The most any one agent may be given.
pub const MAX_LONG_CALLS: usize = 64;

fn default_long_calls() -> usize {
    DEFAULT_LONG_CALLS
}

impl AgentCfg {
    /// `deny-all` always exists; everything else comes from config.
    pub fn profile(&self, name: &str) -> Option<Profile> {
        if name == "deny-all" {
            return Some(Profile::DenyAll);
        }
        self.profiles.get(name).map(|p| p.profile.clone())
    }

    /// How long a sandbox on profile `name` may keep the network open, if the
    /// profile sets its own; `None` means the sweep's `network_open_secs`.
    pub fn open_secs(&self, name: &str) -> Option<i64> {
        self.profiles.get(name).and_then(|p| p.open_secs)
    }

    pub fn has_caps(&self) -> bool {
        !self.grants.is_empty()
    }

    /// True iff any name in `active` is present in `self.grants` with `g.egress == true`.
    pub fn has_egress_grant(&self, active: &[String]) -> bool {
        active
            .iter()
            .any(|name| self.grants.get(name).is_some_and(|g| g.egress))
    }

    /// Resolves `active` capability names into `{ "<name>": { "scope": ..., "limits": ... } }`.
    pub fn resolve_grants_json(&self, active: &[String]) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        for name in active {
            if let Some(g) = self.grants.get(name) {
                map.insert(
                    name.clone(),
                    serde_json::json!({
                        "scope": g.scope,
                        "limits": g.limits,
                    }),
                );
            }
        }
        serde_json::Value::Object(map)
    }

    /// Sorted, deduplicated grant names from `default_grant_set` if configured, else empty.
    pub fn default_grants(&self) -> Vec<String> {
        let Some(set_name) = &self.default_grant_set else {
            return vec![];
        };
        let Some(list) = self.grant_sets.get(set_name) else {
            return vec![];
        };
        list.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect()
    }
}

/// One listener per agent; the listener is the identity. It is a unix socket,
/// the only kind (`kind = "unix"`, written out as it always was): only `uid`
/// may connect (SO_PEERCRED), and no Authorization header is needed or read.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "toml::Table")]
pub struct Listen {
    pub path: PathBuf,
    pub uid: UidSpec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnixListen {
    path: PathBuf,
    uid: UidSpec,
}

impl TryFrom<toml::Table> for Listen {
    type Error = String;
    fn try_from(mut t: toml::Table) -> Result<Self, String> {
        let kind = t.remove("kind");
        match kind.as_ref().and_then(toml::Value::as_str) {
            Some("unix") => {}
            // An earlier version listened on TCP with a bearer token per
            // agent; every agent is on a unix socket now, and the TCP
            // listener is gone.
            Some("tcp") => {
                return Err("listen kind \"tcp\" is gone: unix is the only kind, \
                            listen = { kind = \"unix\", path = \"/run/sandbox-broker/<agent>/api.sock\", uid = \"<user>\" } \
                            (token_sha256 and allow_from went with it)"
                    .into())
            }
            _ => return Err("listen: unix is the only kind, { kind = \"unix\", path, uid }".into()),
        }
        let u: UnixListen = toml::Value::Table(t)
            .try_into()
            .map_err(|e: toml::de::Error| format!("listen: {}", e.message()))?;
        Ok(Listen { path: u.path, uid: u.uid })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum UidSpec {
    Num(u32),
    Name(String),
}

impl UidSpec {
    pub fn resolve(&self) -> Result<u32, String> {
        match self {
            UidSpec::Num(n) => Ok(*n),
            UidSpec::Name(name) => {
                let c = std::ffi::CString::new(name.as_str())
                    .map_err(|_| format!("bad user name {name:?}"))?;
                // Called once at start, before anything else could call getpw*.
                let pw = unsafe { libc::getpwnam(c.as_ptr()) };
                if pw.is_null() {
                    return Err(format!("no such user {name:?}"));
                }
                Ok(unsafe { (*pw).pw_uid })
            }
        }
    }
}

/// Which network-profile changes an agent may make.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Switch {
    /// The new profile's allowed set must be a subset of the current one.
    #[default]
    TightenOnly,
    /// Any of the agent's own profiles, either way, but never allow-all.
    OwnProfiles,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawProfile")]
pub enum Profile {
    DenyAll,
    AllowAll,
    Allow(BTreeSet<String>),
}

/// A profile as configured: what it allows, and optionally how long the
/// network may stay open on it before the sweep cuts it to `deny-all`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawProfileCfg")]
pub struct ProfileCfg {
    pub profile: Profile,
    pub open_secs: Option<i64>,
}

/// The bounds of a profile's `open_secs`, in seconds.
pub const OPEN_SECS_RANGE: std::ops::RangeInclusive<i64> = 60..=86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfileCfg {
    mode: Option<String>,
    allow: Option<Vec<String>>,
    open_secs: Option<i64>,
}

impl TryFrom<RawProfileCfg> for ProfileCfg {
    type Error = String;
    fn try_from(r: RawProfileCfg) -> Result<Self, String> {
        if let Some(n) = r.open_secs {
            if r.allow.is_none() {
                return Err("open_secs is for a profile with an allow list, not a mode".into());
            }
            if !OPEN_SECS_RANGE.contains(&n) {
                return Err(format!(
                    "open_secs must be {}..={}",
                    OPEN_SECS_RANGE.start(),
                    OPEN_SECS_RANGE.end()
                ));
            }
        }
        let profile = Profile::try_from(RawProfile { mode: r.mode, allow: r.allow })?;
        Ok(ProfileCfg { profile, open_secs: r.open_secs })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    mode: Option<String>,
    allow: Option<Vec<String>>,
}

impl TryFrom<RawProfile> for Profile {
    type Error = String;
    fn try_from(r: RawProfile) -> Result<Self, String> {
        match (r.mode.as_deref(), r.allow) {
            (Some("deny-all"), None) => Ok(Profile::DenyAll),
            (Some("allow-all"), None) => Ok(Profile::AllowAll),
            (None, Some(list)) if !list.is_empty() => {
                let mut set = BTreeSet::new();
                for d in list {
                    let d = d.to_ascii_lowercase();
                    let ok = !d.is_empty()
                        && d.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-*".contains(&b));
                    if !ok {
                        return Err(format!("bad domain {d:?}"));
                    }
                    set.insert(d);
                }
                Ok(Profile::Allow(set))
            }
            _ => Err(
                "a profile is {mode = \"deny-all\"|\"allow-all\"} or {allow = [domains]}".into(),
            ),
        }
    }
}

impl Profile {
    /// What the runner takes (docs/runner.md: `names`, `any_name`): an
    /// allowlist as it is, `*.suffix` entries included, and `allow-all` as
    /// `any_name`. `deny-all` is neither.
    pub fn runner_names(&self) -> (Vec<String>, bool) {
        match self {
            Profile::DenyAll => (vec![], false),
            Profile::AllowAll => (vec![], true),
            Profile::Allow(d) => (d.iter().cloned().collect(), false),
        }
    }

    /// Is everything `self` allows also allowed by `other`? Domains compare as
    /// literal strings, so a wildcard only covers itself.
    pub fn subset_of(&self, other: &Profile) -> bool {
        match (self, other) {
            (Profile::DenyAll, _) | (_, Profile::AllowAll) => true,
            (Profile::Allow(a), Profile::Allow(b)) => a.is_subset(b),
            _ => false,
        }
    }
}

/// What every program that reads a config prints for its problems: each as
/// `sandbox-broker: {path}: {problem}`. The result is for a caller whose
/// failure is printed behind one leading `sandbox-broker: ` (main's `fail`),
/// so that prefix is left off the first line only; a problem that is itself
/// several lines (a TOML error) carries it on its first line alone.
pub fn problem_lines(path: &str, problems: &[String]) -> String {
    problems
        .iter()
        .map(|p| format!("{path}: {p}"))
        .collect::<Vec<_>>()
        .join("\nsandbox-broker: ")
}

impl Config {
    /// The config, or every problem with it joined one per line. See
    /// [`Config::parse_all`] for the list itself.
    pub fn parse(text: &str) -> Result<Config, String> {
        Config::parse_all(text).map_err(|p| p.join("\n"))
    }

    /// The config, or every problem with it, one string each. A TOML syntax
    /// or type error is a single problem: nothing past it can be checked.
    pub fn parse_all(text: &str) -> Result<Config, Vec<String>> {
        let cfg: Config = toml::from_str(text).map_err(|e| vec![e.to_string()])?;
        let problems = cfg.validate();
        if problems.is_empty() {
            Ok(cfg)
        } else {
            Err(problems)
        }
    }

    /// How long the network may stay open for a sandbox of `agent` on
    /// `profile` before the sweep cuts it: the profile's `open_secs`, else
    /// `sweep.network_open_secs`. An agent or profile not in config gets the
    /// sweep's.
    pub fn open_limit(&self, agent: &str, profile: &str) -> i64 {
        self.agents
            .get(agent)
            .and_then(|a| a.open_secs(profile))
            .unwrap_or(self.sweep.network_open_secs)
    }

    pub fn group(&self, agent: &str) -> &CapGroup {
        &self.cap_groups[&self.agents[agent].cap_group]
    }

    /// Every agent sharing `agent`'s cap group, itself included.
    pub fn group_agents(&self, agent: &str) -> Vec<&str> {
        let g = &self.agents[agent].cap_group;
        self.agents
            .iter()
            .filter(|(_, a)| &a.cap_group == g)
            .map(|(n, _)| n.as_str())
            .collect()
    }

    /// The runner `agent`'s sandboxes run on. Validated at load: an agent
    /// names a runner, or exactly one is configured.
    pub fn runner(&self, agent: &str) -> &str {
        self.agents[agent]
            .runner
            .as_deref()
            .unwrap_or_else(|| self.runners.keys().next().expect("validated: a runner"))
    }

    /// The most sandboxes of `agent` holding a disk at once.
    pub fn workspaces_max(&self, agent: &str) -> i64 {
        self.agents[agent].workspaces_max.unwrap_or_else(|| {
            self.agents[agent].max_persistent
                + self.group(agent).max_running.unwrap_or(UNCAPPED_RUNNING)
        })
    }

    /// Every problem with the config, one string each, in the order the rules
    /// run. Empty means valid. A rule that rests on something an earlier rule
    /// found wrong is skipped rather than reported again (no runners: the
    /// agents' runner names are not looked up; a `_max` under 1: its
    /// `_default` is not measured against it).
    fn validate(&self) -> Vec<String> {
        let id = crate::rules::valid_id;
        let mut p: Vec<String> = Vec::new();
        if let Some(a) = self.metrics_listen {
            if !a.ip().is_loopback() {
                p.push("metrics_listen must be a loopback address".into());
            }
        }
        if self.runners.is_empty() {
            p.push("no runners configured: at least one [runners.<name>] with its socket".into());
        }
        for (name, r) in &self.runners {
            if !id(name) {
                p.push(format!("runner name {name:?} must match ^[A-Za-z0-9_-]+$"));
            }
            if !r.socket.is_absolute() {
                p.push(format!("runner {name}: socket must be an absolute path"));
            }
        }
        if self.agents.is_empty() {
            p.push("no agents configured".into());
        }
        if self.audit.retention_days == 0 {
            p.push("audit.retention_days must be at least 1: the audit's rows are pruned after it, and 0 would keep none".into());
        }
        if self.runners.len() > 1 && self.agents.values().any(|a| a.runner.is_none()) {
            p.push("with more than one runner, every agent names its runner".into());
        }
        for (name, g) in &self.cap_groups {
            if !(1..=MAX_VCPUS).contains(&g.max_vcpus) {
                p.push(format!("cap group {name}: max_vcpus must be 1..={MAX_VCPUS}"));
            }
        }
        // Listener path -> the first agent that has it.
        let mut listeners: BTreeMap<String, &str> = BTreeMap::new();
        for (name, a) in &self.agents {
            if !id(name) {
                p.push(format!("agent name {name:?} must match ^[A-Za-z0-9_-]+$"));
            }
            if !self.cap_groups.contains_key(&a.cap_group) {
                p.push(format!("agent {name}: no cap group {:?}", a.cap_group));
            }
            if let Some(r) = &a.runner {
                // With no runners at all, that is already said once.
                if !self.runners.is_empty() && !self.runners.contains_key(r) {
                    p.push(format!("agent {name}: no runner {r:?}"));
                }
            }
            let key = a.listen.path.display().to_string();
            match listeners.get(&key) {
                Some(other) => p.push(format!(
                    "agent {name}: listener reused (agent {other} has {key})"
                )),
                None => {
                    listeners.insert(key, name.as_str());
                }
            }
            if a.profiles.contains_key("deny-all") {
                p.push(format!("agent {name}: deny-all is built in"));
            }
            for pn in a.profiles.keys().filter(|pn| !id(pn)) {
                p.push(format!("agent {name}: bad profile name {pn:?}"));
            }
            for (pname, pr) in &a.profiles {
                if pr.open_secs.is_some_and(|n| n <= self.sweep.network_warn_secs) {
                    p.push(format!(
                        "agent {name}: profile {pname}: open_secs must be more than sweep.network_warn_secs ({}), or the warning would come before the network opened",
                        self.sweep.network_warn_secs
                    ));
                }
            }
            if a.secret_env_allow.len() > 16 {
                p.push(format!("agent {name}: secret_env_allow lists at most 16 names"));
            }
            let mut seen = BTreeSet::new();
            let mut said_twice = BTreeSet::new();
            let mut bad_form = false;
            for n in &a.secret_env_allow {
                let b = n.as_bytes();
                let ok = (1..=64).contains(&b.len())
                    && (b[0].is_ascii_alphabetic() || b[0] == b'_')
                    && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_');
                if !ok {
                    // The message is the same for every bad name: once.
                    if !bad_form {
                        p.push(format!(
                            "agent {name}: secret_env_allow names must match ^[A-Za-z_][A-Za-z0-9_]{{0,63}}$"
                        ));
                    }
                    bad_form = true;
                    continue;
                }
                if !seen.insert(n) && said_twice.insert(n) {
                    p.push(format!("agent {name}: secret_env_allow lists {n:?} twice"));
                }
            }
            if !(1..=MAX_LONG_CALLS).contains(&a.long_calls_max) {
                p.push(format!(
                    "agent {name}: long_calls_max must be 1..={MAX_LONG_CALLS}"
                ));
            }
            if !a.persistent_allowed && a.max_persistent > 0 {
                p.push(format!(
                    "agent {name}: max_persistent set but persistence not allowed"
                ));
            }
            for (what, max, default) in [
                ("mem_mb", a.mem_mb_max, a.mem_mb_default),
                ("disk_mb", a.disk_mb_max, a.disk_mb_default),
            ] {
                if max < 1 {
                    // The default has nothing to be measured against.
                    p.push(format!("agent {name}: {what}_max must be at least 1"));
                } else if default < 1 || default > max {
                    p.push(format!(
                        "agent {name}: {what}_default must be 1..={what}_max ({max})"
                    ));
                }
            }
            if a.workspaces_max.is_some_and(|w| w < 1) {
                p.push(format!("agent {name}: workspaces_max must be at least 1"));
            }
            if a.idle_secs.is_some_and(|s| s < 0) {
                p.push(format!(
                    "agent {name}: idle_secs must be at least 0 (0 disables idle stop)"
                ));
            }
            if let Some(d) = a.timeout_default_ms {
                if d == 0 || d > a.timeout_max_ms {
                    p.push(format!(
                        "agent {name}: timeout_default_ms must be 1..=timeout_max_ms ({})",
                        a.timeout_max_ms
                    ));
                }
            }
            if a.persistent_unused_secs.is_some_and(|s| s < 0) {
                p.push(format!(
                    "agent {name}: persistent_unused_secs must be at least 0 (0: idle time alone never deletes)"
                ));
            }
            if let Some(ep) = &a.daemon_entrypoint {
                let ok = ep.starts_with('/')
                    && ep.len() <= 256
                    && ep.bytes().all(|b| (0x21..0x7f).contains(&b) && b != b'"')
                    && !ep.split('/').any(|s| s == "..");
                if !ok {
                    p.push(format!(
                        "agent {name}: daemon_entrypoint must be an absolute path of at most 256 printable non-whitespace ASCII bytes without '..' or a double quote"
                    ));
                }
            }
            if let Some(b) = &a.bundle {
                let bytes = b.as_bytes();
                let ok = (1..=40).contains(&bytes.len())
                    && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
                    && bytes[1..].iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
                if !ok {
                    p.push(format!(
                        "agent {name}: bundle {b:?} must match ^[a-z0-9][a-z0-9-]{{0,39}}$"
                    ));
                }
            }
            for (cap_name, g) in &a.grants {
                if !valid_cap_name(cap_name) {
                    p.push(format!(
                        "agent {name}: grant {cap_name:?} must match ^[a-z0-9][a-z0-9._-]{{0,63}}$"
                    ));
                }
                if !g.scope.is_object() {
                    p.push(format!(
                        "agent {name}: grant {cap_name:?} scope must be a table/object"
                    ));
                }
                if !g.limits.is_object() {
                    p.push(format!(
                        "agent {name}: grant {cap_name:?} limits must be a table/object"
                    ));
                }
            }
            for (set_name, caps) in &a.grant_sets {
                if !id(set_name) {
                    p.push(format!("agent {name}: bad grant_set name {set_name:?}"));
                }
                let mut said = BTreeSet::new();
                for cap_name in caps {
                    if !a.grants.contains_key(cap_name) && said.insert(cap_name) {
                        p.push(format!(
                            "agent {name}: grant_set {set_name:?} references unknown grant {cap_name:?}"
                        ));
                    }
                }
            }
            if let Some(def_set) = &a.default_grant_set {
                if !a.grant_sets.contains_key(def_set) {
                    p.push(format!(
                        "agent {name}: default_grant_set {def_set:?} is not in grant_sets"
                    ));
                }
            }
        }
        for (name, r) in &self.runners {
            if r.disk_reclaim_below_bytes < 0
                || r.disk_reclaim_target_bytes < 0
                || r.disks_reclaim_above_bytes < 0
                || r.disks_reclaim_target_bytes < 0
            {
                p.push(format!(
                    "runner {name}: the disk-reclaim thresholds must be at least 0 (0: disabled)"
                ));
            }
            if r.disk_reclaim_below_bytes > 0
                && r.disk_reclaim_target_bytes > 0
                && r.disk_reclaim_target_bytes < r.disk_reclaim_below_bytes
            {
                p.push(format!(
                    "runner {name}: disk_reclaim_target_bytes ({}) must be at least disk_reclaim_below_bytes ({})",
                    r.disk_reclaim_target_bytes, r.disk_reclaim_below_bytes
                ));
            }
            if r.disks_reclaim_above_bytes > 0
                && r.disks_reclaim_target_bytes > r.disks_reclaim_above_bytes
            {
                p.push(format!(
                    "runner {name}: disks_reclaim_target_bytes ({}) must be at most disks_reclaim_above_bytes ({})",
                    r.disks_reclaim_target_bytes, r.disks_reclaim_above_bytes
                ));
            }
            if r.disk_reclaim_min_age_secs < 0 {
                p.push(format!(
                    "runner {name}: disk_reclaim_min_age_secs must be at least 0"
                ));
            }
            if r.disk_reclaim_max_per_sweep < 1 {
                p.push(format!(
                    "runner {name}: disk_reclaim_max_per_sweep must be at least 1"
                ));
            }
        }
        if self.sweep.idle_secs <= 0 {
            p.push(
                "sweep.idle_secs must be at least 1 (set per-agent idle_secs = 0 to disable idle stop)"
                    .into(),
            );
        }
        if self.sweep.persistent_unused_secs < 0 {
            p.push(
                "sweep.persistent_unused_secs must be at least 0 (0: idle time alone never deletes)"
                    .into(),
            );
        }
        if let Some(c) = &self.control {
            if self.agents.values().any(|a| a.listen.path == c.listen.path) {
                p.push(format!(
                    "control: listener reused ({} is an agent's listen.path); the control socket is a listener of its own, on a path no agent has",
                    c.listen.path.display()
                ));
            }
        }
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
        db_path = ":memory:"
        [runners.host1]
        socket = "/run/sb-runner/api.sock"
        [cap_groups.assistant]
        [agents.assistant]
        cap_group = "assistant"
        listen = { kind = "unix", path = "/tmp/x/assistant.sock", uid = 1 }
        timeout_max_ms = 600000
        extend_max_ms = 60000
    "#;

    #[test]
    fn agent_idle_and_timeout_default_defaults_and_valid_overrides() {
        let cfg = Config::parse(BASE).unwrap();
        assert_eq!(cfg.agents["assistant"].idle_secs, None);
        assert_eq!(cfg.agents["assistant"].timeout_default_ms, None);

        let zero_idle = Config::parse(&format!("{BASE}\nidle_secs = 0\n")).unwrap();
        assert_eq!(zero_idle.agents["assistant"].idle_secs, Some(0));

        let custom = Config::parse(&format!(
            "{BASE}\nidle_secs = 3600\ntimeout_default_ms = 450000\n"
        ))
        .unwrap();
        assert_eq!(custom.agents["assistant"].idle_secs, Some(3600));
        assert_eq!(custom.agents["assistant"].timeout_default_ms, Some(450_000));

        let at_max = Config::parse(&format!("{BASE}\ntimeout_default_ms = 600000\n")).unwrap();
        assert_eq!(at_max.agents["assistant"].timeout_default_ms, Some(600_000));
    }

    #[test]
    fn agent_idle_and_timeout_default_reject_invalid() {
        let neg_idle = Config::parse(&format!("{BASE}\nidle_secs = -1\n")).unwrap_err();
        assert!(neg_idle.contains("idle_secs"), "{neg_idle}");

        for bad_sweep in ["idle_secs = 0", "idle_secs = -5"] {
            let err = Config::parse(&format!("{BASE}\n[sweep]\n{bad_sweep}\n")).unwrap_err();
            assert!(err.contains("sweep.idle_secs"), "{bad_sweep}: {err}");
        }

        let zero_timeout =
            Config::parse(&format!("{BASE}\ntimeout_default_ms = 0\n")).unwrap_err();
        assert!(zero_timeout.contains("timeout_default_ms"), "{zero_timeout}");

        let over_max =
            Config::parse(&format!("{BASE}\ntimeout_default_ms = 600001\n")).unwrap_err();
        assert!(over_max.contains("timeout_default_ms"), "{over_max}");
    }

    #[test]
    fn agent_bundle_and_entrypoint() {
        let def = Config::parse(BASE).unwrap();
        assert_eq!(def.agents["assistant"].daemon_entrypoint, None);
        assert_eq!(def.agents["assistant"].bundle, None);

        let ok = Config::parse(&format!(
            "{BASE}\ndaemon_entrypoint = \"/opt/bundle/bot-daemon\"\nbundle = \"bot-runtime\"\n"
        ))
        .unwrap();
        assert_eq!(ok.agents["assistant"].daemon_entrypoint.as_deref(), Some("/opt/bundle/bot-daemon"));
        assert_eq!(ok.agents["assistant"].bundle.as_deref(), Some("bot-runtime"));

        // The in-guest user split was withdrawn (proposal 0004, H-14): its key is refused.
        let withdrawn = Config::parse(&format!("{BASE}\ndaemon_isolation = true\n")).unwrap_err();
        assert!(withdrawn.contains("daemon_isolation"), "{withdrawn}");

        for bad in [
            "daemon_entrypoint = \"relative/path\"",
            "daemon_entrypoint = \"/opt/bundle/bot daemon\"",
            "daemon_entrypoint = \"/opt/../bot\"",
            // The runner writes it into the guest's command line between double quotes.
            "daemon_entrypoint = '/opt/bundle/bot\"daemon'",
            &format!("daemon_entrypoint = \"/{}\"", "a".repeat(256)),
            "bundle = \"bad/name\"",
            "bundle = \"Bad_Name\"",
            "bundle = \"-bad\"",
            &format!("bundle = \"{}\"", "a".repeat(41)),
            "bundle = \"\"",
        ] {
            let err = Config::parse(&format!("{BASE}\n{bad}\n")).unwrap_err();
            assert!(err.contains("daemon_entrypoint") || err.contains("bundle"), "{bad}: {err}");
        }
    }

    #[test]
    fn agent_grants_config_and_helpers() {
        let def = Config::parse(BASE).unwrap();
        let a = &def.agents["assistant"];
        assert!(!a.has_caps());
        let empty_set_only = Config::parse(&format!("{BASE}\ngrant_sets = {{ empty = [] }}\n")).unwrap();
        assert!(!empty_set_only.agents["assistant"].has_caps());
        assert!(a.default_grants().is_empty());
        assert!(!a.has_egress_grant(&["gh.read".into()]));
        assert_eq!(a.resolve_grants_json(&["gh.read".into()]), serde_json::json!({}));

        let with_grants = Config::parse(&format!(
            "{BASE}\n\
            grant_sets = {{ read = [\"gh.read\", \"local.kv\", \"gh.read\"] }}\n\
            default_grant_set = \"read\"\n\
            [agents.assistant.grants.\"gh.read\"]\n\
            scope = {{ repos = [\"org/repo\"] }}\n\
            limits = {{ rpm = 60 }}\n\
            [agents.assistant.grants.\"local.kv\"]\n\
            egress = false\n"
        ))
        .unwrap();
        let a = &with_grants.agents["assistant"];
        assert!(a.has_caps());
        assert!(a.grants["gh.read"].egress, "egress defaults to true");
        assert!(!a.grants["local.kv"].egress);
        assert_eq!(a.default_grants(), vec!["gh.read", "local.kv"]);
        assert!(a.has_egress_grant(&["gh.read".into()]));
        assert!(!a.has_egress_grant(&["local.kv".into()]));
        assert!(!a.has_egress_grant(&["removed.cap".into()]));
        assert_eq!(
            a.resolve_grants_json(&["gh.read".into(), "local.kv".into(), "missing".into()]),
            serde_json::json!({
                "gh.read": {"scope": {"repos": ["org/repo"]}, "limits": {"rpm": 60}},
                "local.kv": {"scope": {}, "limits": {}},
            })
        );

        for bad in [
            "grants = { \"BadCap\" = {} }",
            "grants = { \"-bad\" = {} }",
            &format!("grants = {{ \"{}\" = {{}} }}", "a".repeat(65)),
            "grants = { \"ok.cap\" = { scope = \"not-an-obj\" } }",
            "grants = { \"ok.cap\" = { limits = [1, 2] } }",
            "grant_sets = { \"bad/set\" = [] }",
            "grant_sets = { \"s\" = [\"missing\"] }",
            "default_grant_set = \"missing\"",
        ] {
            let err = Config::parse(&format!("{BASE}\n{bad}\n")).unwrap_err();
            assert!(
                err.contains("grant") || err.contains("grant_set") || err.contains("default_grant_set"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn secret_env_allow_is_validated_and_off_by_default() {
        assert!(Config::parse(BASE).unwrap().agents["assistant"].secret_env_allow.is_empty());
        let ok = Config::parse(&format!("{BASE}\nsecret_env_allow = [\"ANTHROPIC_API_KEY\", \"_a1\"]\n")).unwrap();
        assert_eq!(ok.agents["assistant"].secret_env_allow, ["ANTHROPIC_API_KEY", "_a1"]);
        let empty = Config::parse(&format!("{BASE}\nsecret_env_allow = []\n")).unwrap();
        assert!(empty.agents["assistant"].secret_env_allow.is_empty());
        let long = "A".repeat(65);
        let many: Vec<String> = (0..17).map(|i| format!("\"N{i}\"")).collect();
        for bad in [
            "[\"1ABC\"]".to_string(),
            "[\"A-B\"]".to_string(),
            "[\"\"]".to_string(),
            "[\"A B\"]".to_string(),
            format!("[\"{long}\"]"),
            "[\"DUP\", \"DUP\"]".to_string(),
            format!("[{}]", many.join(", ")),
        ] {
            let err = Config::parse(&format!("{BASE}\nsecret_env_allow = {bad}\n")).unwrap_err();
            assert!(err.contains("secret_env_allow"), "{bad}: {err}");
        }
        let sixteen: Vec<String> = (0..16).map(|i| format!("\"N{i}\"")).collect();
        assert!(Config::parse(&format!("{BASE}\nsecret_env_allow = [{}]\n", sixteen.join(", "))).is_ok());
    }

    #[test]
    fn profile_open_secs_is_validated_and_defaults_to_the_sweeps() {
        let with = |p: &str| format!("{BASE}\nprofiles.p = {p}\n");
        let cfg = Config::parse(&with("{ allow = [\"a.example\"], open_secs = 14400 }")).unwrap();
        assert_eq!(cfg.open_limit("assistant", "p"), 14_400);
        assert_eq!(cfg.agents["assistant"].profile("p").unwrap().runner_names().0, ["a.example"]);
        let plain = Config::parse(&with("{ allow = [\"a.example\"] }")).unwrap();
        assert_eq!(plain.open_limit("assistant", "p"), 900, "absent: the sweep's value");
        assert_eq!(plain.open_limit("assistant", "deny-all"), 900);
        assert_eq!(plain.open_limit("gone", "p"), 900);
        for ok in ["86400", "301"] {
            assert!(Config::parse(&with(&format!("{{ allow = [\"a.example\"], open_secs = {ok} }}"))).is_ok(), "{ok}");
        }
        for bad in ["59", "0", "-1", "86401", "300", "120"] {
            assert!(
                Config::parse(&with(&format!("{{ allow = [\"a.example\"], open_secs = {bad} }}"))).is_err(),
                "{bad}"
            );
        }
        // Not for a mode profile.
        assert!(Config::parse(&with("{ mode = \"allow-all\", open_secs = 3600 }")).is_err());
        assert!(Config::parse(&with("{ mode = \"deny-all\", open_secs = 3600 }")).is_err());
        // The warning relation is read from the sweep's own setting.
        let short = format!("{BASE}\nprofiles.p = {{ allow = [\"a.example\"], open_secs = 100 }}\n[sweep]\nnetwork_warn_secs = 60\n");
        assert!(Config::parse(&short).is_ok());
    }

    /// A config with agents named `a` and `b`, and `extra` after them.
    fn two_agents(extra: &str) -> String {
        format!(
            r#"
        db_path = ":memory:"
        [runners.host1]
        socket = "/run/sb-runner/api.sock"
        [cap_groups.g]
        [agents.a]
        cap_group = "g"
        listen = {{ kind = "unix", path = "/tmp/x/a.sock", uid = 1 }}
        timeout_max_ms = 600000
        extend_max_ms = 60000
        [agents.b]
        cap_group = "g"
        listen = {{ kind = "unix", path = "/tmp/x/b.sock", uid = 1 }}
        timeout_max_ms = 600000
        extend_max_ms = 60000
        {extra}
    "#
        )
    }

    #[test]
    fn every_independent_problem_is_reported() {
        // Three mistakes in three places: a runner's socket, one agent's
        // idle_secs, and the sweep's. Each is named, one per line.
        let text = two_agents("")
            .replace("/run/sb-runner/api.sock", "relative.sock")
            .replace(
                "[agents.b]",
                "[agents.b]\nidle_secs = -5",
            )
            + "\n[sweep]\nidle_secs = 0\n";
        let all = Config::parse_all(&text).err().unwrap();
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(all[0].contains("runner host1: socket must be an absolute path"));
        assert!(all[1].contains("agent b: idle_secs must be at least 0"));
        assert!(all[2].contains("sweep.idle_secs must be at least 1"));
        // `parse` carries the same, joined one per line.
        let joined = Config::parse(&text).unwrap_err();
        assert_eq!(joined.lines().count(), 3, "{joined}");
        assert_eq!(joined, all.join("\n"));
    }

    #[test]
    fn a_dependent_rule_does_not_cascade() {
        // A missing cap group is one problem for the agent, and the other
        // agent's own mistake is still found.
        let text = two_agents("")
            .replacen("cap_group = \"g\"", "cap_group = \"nope\"", 1)
            .replacen("[agents.b]", "[agents.b]\nmem_mb_max = 0\nmem_mb_default = 512", 1);
        let all = Config::parse_all(&text).err().unwrap();
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(all[0].contains("agent a: no cap group \"nope\""));
        // max under 1: the default is not also measured against it.
        assert!(all[1].contains("agent b: mem_mb_max must be at least 1"));
        // No runners: said once, not once per agent that names one.
        let none = two_agents("").replace("[runners.host1]\n        socket = \"/run/sb-runner/api.sock\"", "[runners]")
            .replace("cap_group = \"g\"", "cap_group = \"g\"\n        runner = \"r\"");
        let all = Config::parse_all(&none).err().unwrap();
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(all[0].contains("no runners configured"));
    }

    #[test]
    fn a_reused_listener_names_who_has_it() {
        let text = two_agents("").replace("/tmp/x/b.sock", "/tmp/x/a.sock");
        let all = Config::parse_all(&text).err().unwrap();
        assert_eq!(
            all,
            vec!["agent b: listener reused (agent a has /tmp/x/a.sock)".to_string()]
        );
    }

    #[test]
    fn a_duplicate_is_said_once() {
        let text = two_agents("")
            .replacen(
                "[agents.b]",
                "secret_env_allow = [\"X\", \"X\", \"X\", \"Y\", \"Y\"]\n        grants.g1 = { scope = {}, limits = {} }\n        grant_sets = { s = [\"nope\", \"nope\", \"g1\"] }\n        [agents.b]",
                1,
            );
        let all = Config::parse_all(&text).err().unwrap();
        let said = |needle: &str| all.iter().filter(|l| l.contains(needle)).count();
        assert_eq!(said("lists \"X\" twice"), 1, "{all:?}");
        assert_eq!(said("lists \"Y\" twice"), 1, "{all:?}");
        assert_eq!(said("unknown grant \"nope\""), 1, "{all:?}");
        assert_eq!(all.len(), 3, "{all:?}");
    }

    #[test]
    fn every_problem_line_carries_the_path() {
        let two = vec!["one".to_string(), "two\n  more of two".to_string()];
        assert_eq!(
            problem_lines("/c.toml", &two),
            "/c.toml: one\nsandbox-broker: /c.toml: two\n  more of two"
        );
    }
}
